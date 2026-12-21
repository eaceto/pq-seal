package dev.eaceto.libs.pqseal

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests of the release build of the library. To do them, run:
 *
 *     ./gradlew :pqseal:testReleaseUnitTest
 *
 * The debug build has a setting that permits keys in software, for the tests
 * on an emulator. The release build must not contain this setting.
 */
class ReleaseHardwareTest {
    @Test
    fun releaseBuildHasNoSettingForKeysInSoftware() {
        // The ML-DSA key is the key in the Android Keystore.
        assertSame(KeystoreMldsa, Hardware.standard.mldsa)
        // A key that is not in the secure hardware is not accepted.
        assertEquals(PQSealError.HARDWARE_NOT_AVAILABLE, errorOf { Hardware.standard.require(false) })
        assertNull(errorOf { Hardware.standard.require(true) })

        // The class has no constructor that gets a different ML-DSA key or a
        // setting, and no field for a setting.
        val type = Hardware::class.java
        for (constructor in type.declaredConstructors) {
            assertTrue(
                constructor.toString(),
                constructor.parameterTypes.none { it == MldsaKey::class.java || it == Boolean::class.javaPrimitiveType },
            )
        }
        assertTrue(type.declaredFields.none { it.type == Boolean::class.javaPrimitiveType })
        assertTrue(type.declaredMethods.none { it.name.contains("software", ignoreCase = true) })
    }
}
