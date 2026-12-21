package dev.eaceto.libs.pqseal

/**
 * The secure hardware that the library uses. This is the file for a debug
 * build of the library.
 *
 * The library always uses [standard]. The tests on a device or an emulator
 * without the necessary secure hardware use different values. Thus they can
 * examine the other parts of the library.
 *
 * A release build of the library has a different file. There, the class has
 * only the value [standard], and a key in software is never permitted.
 */
internal class Hardware(
    /** The ML-DSA-87 private key of an identity. */
    val mldsa: MldsaKey,
    /** Only the tests set this value to true. Then a key can be in software. */
    val softwareKeysPermitted: Boolean = false,
) {
    /** Throws `HARDWARE_NOT_AVAILABLE` if a key is not in the secure hardware. */
    fun require(inSecureHardware: Boolean) {
        if (!inSecureHardware && !softwareKeysPermitted) {
            throw PQSealException(PQSealError.HARDWARE_NOT_AVAILABLE)
        }
    }

    companion object {
        val standard = Hardware(KeystoreMldsa)
    }
}
