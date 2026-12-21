package dev.eaceto.libs.pqseal

/**
 * The secure hardware that the library uses. This is the file for a release
 * build of the library.
 *
 * The class has only the value [standard]: the ML-DSA-87 key is in the
 * Android Keystore, and each key must be in the secure hardware. A release
 * build has no setting that permits a key in software. The debug build has
 * such a setting for the tests on an emulator.
 */
internal class Hardware private constructor() {
    /** The ML-DSA-87 private key of an identity. */
    val mldsa: MldsaKey
        get() = KeystoreMldsa

    /** Throws `HARDWARE_NOT_AVAILABLE` if a key is not in the secure hardware. */
    fun require(inSecureHardware: Boolean) {
        if (!inSecureHardware) {
            throw PQSealException(PQSealError.HARDWARE_NOT_AVAILABLE)
        }
    }

    companion object {
        val standard = Hardware()
    }
}
