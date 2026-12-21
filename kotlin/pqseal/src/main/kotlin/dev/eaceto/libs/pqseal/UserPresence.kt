package dev.eaceto.libs.pqseal

import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The approval of the user for one operation with the private keys.
 *
 * The private keys of an identity with user presence work only for a short
 * time after the user gives biometrics or the screen lock credential. For
 * each operation, the library shows the system prompt, then uses the private
 * keys immediately.
 */
internal object UserPresence {
    /** The minimum time for which the private keys work after the approval, in seconds. */
    const val MINIMUM_SECONDS = 5

    /**
     * Returns the time for which the private keys work after the approval, in
     * seconds. One operation uses two or three private keys. This time must
     * be sufficient to start the use of each key.
     *
     * The value comes from the integer resource `pqseal_user_presence_seconds`.
     * The default value is 10. An app can replace it. The library reads the
     * value when it makes an identity. The keys of the identity keep that
     * value.
     */
    fun seconds(context: Context): Int = seconds(context.resources.getInteger(R.integer.pqseal_user_presence_seconds))

    /** Returns the configured time, or the minimum time if the configured time is too short. */
    fun seconds(configured: Int): Int = maxOf(configured, MINIMUM_SECONDS)

    /** Biometrics of class 3, or the PIN, the pattern or the password. */
    const val AUTHENTICATORS =
        BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL

    /**
     * Shows the system prompt and waits for the result. Throws
     * `USER_AUTHENTICATION_FAILED` if the user does not approve.
     *
     * The app must be in the foreground. The function gets the result on a
     * thread of the library, not on the main thread. Thus it also works if
     * the app stops the main thread until the operation is complete.
     */
    fun confirm(context: Context) {
        val done = CountDownLatch(1)
        val approved = AtomicBoolean(false)
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) {
                approved.set(true)
                done.countDown()
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                done.countDown()
            }

            // onAuthenticationFailed tells that one try was not correct. The
            // prompt stays on the screen, thus there is nothing to do.
        }
        try {
            BiometricPrompt.Builder(context)
                .setTitle(context.getString(R.string.pqseal_user_presence_title))
                .apply {
                    // The app can give a text that tells the user the reason.
                    val reason = context.getString(R.string.pqseal_user_presence_reason)
                    if (reason.isNotEmpty()) setSubtitle(reason)
                }
                .setAllowedAuthenticators(AUTHENTICATORS)
                .build()
                .authenticate(CancellationSignal(), Platform.executor, callback)
        } catch (e: Exception) {
            throw PQSealException(PQSealError.USER_AUTHENTICATION_FAILED, e)
        }
        done.await()
        if (!approved.get()) {
            throw PQSealException(PQSealError.USER_AUTHENTICATION_FAILED)
        }
    }
}
