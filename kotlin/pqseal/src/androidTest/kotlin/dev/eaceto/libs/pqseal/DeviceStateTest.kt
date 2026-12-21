package dev.eaceto.libs.pqseal

import android.app.KeyguardManager
import android.os.ParcelFileDescriptor
import android.os.UserManager
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeNotNull
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Tests that change the state of the device: they lock the screen, or they
 * need a restart of the device. They run only with an argument.
 *
 * The test process has no screen. Thus it uses the library as a service in
 * the background does.
 */
@RunWith(AndroidJUnit4::class)
class DeviceStateTest {
    private val data = "location 52.37, 4.89".toByteArray()
    private val arguments = InstrumentationRegistry.getArguments()

    private fun shell(command: String) {
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        ParcelFileDescriptor.AutoCloseInputStream(automation.executeShellCommand(command)).use { it.readBytes() }
    }

    /** Signs, decrypts, seals and opens with two identities without user presence. */
    private fun allOperations(ids: List<String>, publicKeys: List<ByteArray>) {
        assertTrue(PQSeal.verify(Device.sign(data, ids[0]), data, publicKeys[0]))
        assertArrayEquals(data, Device.decrypt(PQSeal.encrypt(data, publicKeys[0]), ids[0]))
        val sealed = Device.seal(data, ids[0], publicKeys[1])
        assertArrayEquals(data, Device.open(sealed, ids[1], publicKeys[0]))
    }

    /**
     * An identity without user presence works while the screen is locked.
     * This is the case of a service in the background.
     *
     * The test locks the screen and does not unlock it. Give the argument
     * `pqsealLockScreen` = `1` to do the test.
     */
    @Test
    fun identityWorksWhileTheScreenIsLocked() {
        assumeNotNull(arguments.getString("pqsealLockScreen"))
        assumeTrue(Device.isSecure)
        val keyguard = Device.context.getSystemService(KeyguardManager::class.java)
        Device.withIdentities(2) { ids, publicKeys ->
            shell("input keyevent 223") // Sleep: the screen goes off.
            var seconds = 0
            while (!keyguard.isDeviceLocked && seconds < 60) {
                Thread.sleep(1000)
                seconds++
            }
            Log.i("PQSEALTEST", "locked=${keyguard.isDeviceLocked} after $seconds s")
            assertTrue("The device did not lock in 60 seconds.", keyguard.isDeviceLocked)
            allOperations(ids, publicKeys)
            // A new identity can also be made while the screen is locked.
            val id = Device.newId()
            try {
                val publicKey = Device.createIdentity(id)
                assertTrue(PQSeal.verify(Device.sign(data, id), data, publicKey))
            } finally {
                Device.deleteIdentity(id)
            }
            assertTrue(keyguard.isDeviceLocked)
        }
    }

    /**
     * The identities before the first unlock after the device started.
     *
     * The sequence, with the argument `pqsealBootPhase`:
     *
     * 1. `create`: makes two identities.
     * 2. Start the device again. Do not unlock it.
     * 3. `locked`: the functions that need an identity give `IDENTITY_LOCKED`.
     * 4. Unlock the device.
     * 5. `unlocked`: the identities work. The test deletes them.
     */
    @Test
    fun identitiesBeforeTheFirstUnlock() {
        val phase = arguments.getString("pqsealBootPhase")
        assumeNotNull(phase)
        val ids = listOf("pqseal-boot-a", "pqseal-boot-b")
        val unlocked = Device.context.getSystemService(UserManager::class.java).isUserUnlocked
        Log.i("PQSEALTEST", "boot $phase: user unlocked=$unlocked available=${PQSeal.isAvailable}")
        when (phase) {
            "create" -> {
                ids.forEach(Device::deleteIdentity)
                ids.forEach { Device.createIdentity(it) }
            }
            "locked" -> {
                assertFalse(unlocked)
                val errors = mapOf(
                    "publicKey" to errorOf { PQSeal.publicKey(ids[0]) },
                    "sign" to errorOf { Device.sign(data, ids[0]) },
                    "createIdentity" to errorOf { Device.createIdentity("pqseal-boot-c") },
                    "deleteIdentity" to errorOf { Device.deleteIdentity("pqseal-boot-c") },
                )
                Log.i("PQSEALTEST", "boot locked: $errors")
                assertEquals(PQSealError.IDENTITY_LOCKED, errors["publicKey"])
                assertEquals(PQSealError.IDENTITY_LOCKED, errors["sign"])
                assertEquals(PQSealError.IDENTITY_LOCKED, errors["createIdentity"])
                assertEquals(PQSealError.IDENTITY_LOCKED, errors["deleteIdentity"])
                // The functions that use no identity work.
                assertFalse(PQSeal.verify(ByteArray(Format.SIGNATURE_SIZE), data, ByteArray(Format.PUBLIC_KEY_SIZE)))
            }
            "unlocked" -> {
                assertTrue(unlocked)
                try {
                    allOperations(ids, ids.map { PQSeal.publicKey(it) })
                    assertEquals(PQSealError.IDENTITY_NOT_FOUND, errorOf { PQSeal.publicKey("pqseal-boot-c") })
                } finally {
                    ids.forEach(Device::deleteIdentity)
                }
            }
            else -> throw AssertionError("Unknown phase: $phase")
        }
    }
}
