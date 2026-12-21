/// The place where a device keeps a private key.
public enum PQSealProtection: Sendable, Equatable {
    /// The key is in the Secure Enclave.
    case secureEnclave

    /// The key is in a StrongBox: a separate secure chip of an Android
    /// device. Only the Kotlin library gives this value.
    case strongBox

    /// The key is in the trusted execution environment of an Android
    /// device. Only the Kotlin library gives this value.
    case trustedEnvironment

    /// The library uses the key in software. It keeps the key in encrypted
    /// form, and the key that decrypts it is in a StrongBox. Only the Kotlin
    /// library gives this value.
    case softwareWrappedByStrongBox

    /// The library uses the key in software. It keeps the key in encrypted
    /// form, and the key that decrypts it is in the trusted execution
    /// environment. Only the Kotlin library gives this value.
    case softwareWrappedByTrustedEnvironment
}

/// The place of each of the four private keys of an identity.
///
/// On the Apple platforms, the four keys are always in the Secure Enclave.
public struct PQSealKeyProtection: Sendable, Equatable {
    /// The ML-DSA-87 key.
    public let mldsa: PQSealProtection
    /// The ECDSA P-256 key.
    public let ecdsa: PQSealProtection
    /// The ML-KEM-1024 key.
    public let mlkem: PQSealProtection
    /// The ECDH P-256 key.
    public let ecdh: PQSealProtection
}
