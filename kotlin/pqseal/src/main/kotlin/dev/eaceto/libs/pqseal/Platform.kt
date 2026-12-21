package dev.eaceto.libs.pqseal

import android.app.KeyguardManager
import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.content.pm.PackageManager
import android.database.Cursor
import android.net.Uri
import android.os.UserManager
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.coroutines.suspendCoroutine

/**
 * Gets the application context when the app starts. Thus the library needs no
 * setup call.
 */
internal class PQSealInitializer : ContentProvider() {
    override fun onCreate(): Boolean {
        Platform.applicationContext = context?.applicationContext
        return true
    }

    override fun query(
        uri: Uri, projection: Array<out String>?, selection: String?, selectionArgs: Array<out String>?, sortOrder: String?,
    ): Cursor? = null

    override fun getType(uri: Uri): String? = null

    override fun insert(uri: Uri, values: ContentValues?): Uri? = null

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0

    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?): Int = 0
}

/** The connection of the library to the Android system. */
internal object Platform {
    /** The feature version of a hardware keystore that can make ML-DSA signatures. */
    const val KEYSTORE_WITH_MLDSA = 500

    @Volatile
    var applicationContext: Context? = null

    /** The threads that do the operations of the secure hardware. */
    val executor: ExecutorService = Executors.newCachedThreadPool { runnable ->
        Thread(runnable, "pqseal").apply { isDaemon = true }
    }

    /** Returns the application context. */
    fun context(): Context = applicationContext ?: throw PQSealException(PQSealError.HARDWARE_FAILURE)

    /** Tells if the secure hardware of this device can make ML-DSA signatures. */
    val isAvailable: Boolean
        get() = applicationContext?.packageManager
            ?.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, KEYSTORE_WITH_MLDSA) == true

    /**
     * Tells if this device has a StrongBox with this feature version or a
     * later one. A StrongBox is a separate secure chip.
     */
    fun hasStrongBox(version: Int = 0): Boolean = applicationContext?.packageManager
        ?.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE, version) == true

    /**
     * Returns the application context. Throws `IDENTITY_LOCKED` before the
     * first unlock after the device started, because the identities are not
     * available then.
     */
    fun unlockedContext(): Context {
        val context = context()
        if (context.getSystemService(UserManager::class.java)?.isUserUnlocked != true) {
            throw PQSealException(PQSealError.IDENTITY_LOCKED)
        }
        return context
    }

    /** Tells if the device has a screen lock with a PIN, a pattern or a password. */
    fun isDeviceSecure(context: Context): Boolean =
        context.getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true

    /**
     * Does the work on a background thread. The secure hardware can be slow,
     * and it can wait for the user. All exceptions become [PQSealException].
     */
    suspend fun <T> background(work: () -> T): T = suspendCoroutine { continuation ->
        executor.execute {
            val result = try {
                work()
            } catch (e: Exception) {
                continuation.resumeWithException(pqsealException(e))
                return@execute
            }
            continuation.resume(result)
        }
    }

    /**
     * Changes an exception of the system into an exception of the library.
     *
     * The result is `IDENTITY_INVALID` only if the system tells that a key
     * cannot work again. For an unknown cause, the result is
     * `HARDWARE_FAILURE`.
     */
    fun pqsealException(exception: Throwable): PQSealException {
        var cause: Throwable? = exception
        while (cause != null) {
            when (cause) {
                is PQSealException -> return cause
                // The system made the key permanently not valid, for example
                // because the user removed the screen lock.
                is KeyPermanentlyInvalidatedException -> return PQSealException(PQSealError.IDENTITY_INVALID, exception)
                is UserNotAuthenticatedException ->
                    return PQSealException(PQSealError.USER_AUTHENTICATION_FAILED, exception)
                is android.security.KeyStoreException -> when (cause.numericErrorCode) {
                    android.security.KeyStoreException.ERROR_USER_AUTHENTICATION_REQUIRED ->
                        return PQSealException(PQSealError.USER_AUTHENTICATION_FAILED, exception)
                    // The key is absent, or the system cannot read it again.
                    android.security.KeyStoreException.ERROR_KEY_DOES_NOT_EXIST,
                    android.security.KeyStoreException.ERROR_KEY_CORRUPTED,
                    -> return PQSealException(PQSealError.IDENTITY_INVALID, exception)
                }
            }
            cause = cause.cause.takeIf { it !== cause }
        }
        return PQSealException(PQSealError.HARDWARE_FAILURE, exception)
    }
}
