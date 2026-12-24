//
//  ContactModel.swift
//  post-quantum-solace
//
//  Created by Cole M on 2024-09-18.
//
//  Copyright (c) 2025 NeedleTails Organization.
//
//  This project is licensed under the AGPL-3.0 License.
//
//  See the LICENSE file for more information.
//
//  This file is part of the Post-Quantum Solace SDK, which provides
//  post-quantum cryptographic session management capabilities.
//

import DoubleRatchetKit
import Foundation

/// A class representing a secure model for a contact in the messaging system.
///
/// This class provides encrypted storage for contact information, ensuring that sensitive contact data
/// is protected at rest. It implements the `SecureModelProtocol` to provide a consistent interface
/// for secure data models throughout the system.
///
/// ## Security Features
/// - All contact data is encrypted using symmetric key encryption
/// - Thread-safe operations with proper locking mechanisms
/// - Secure serialization and deserialization of contact properties
///
/// ## Usage
/// ```swift
/// let contactModel = try ContactModel(
///     id: UUID(),
///     props: ContactModel.UnwrappedProps(
///         secretName: "bob_secure",
///         configuration: UserConfiguration(),
///         metadata: ["trustLevel": "high"]
///     ),
///     symmetricKey: symmetricKey
/// )
/// ```
///
/// ## Thread Safety
/// This class uses `@unchecked Sendable` because it manages its own thread safety through
/// the `NIOLock` mechanism. All operations that modify the encrypted data are properly synchronized.
public final class ContactModel: SecureModelProtocol, Codable, @unchecked Sendable {
    /// The unique identifier for the contact model.
    /// This UUID serves as the primary key for the contact and is used for database operations.
    public let id: UUID
    
    /// The encrypted data associated with the contact model.
    /// Contains the serialized and encrypted contact properties. This data is opaque and
    /// requires the correct symmetric key for decryption.
    ///
    /// The session cache hands one instance to every caller, so a store reads these bytes
    /// to write the row while another call's `updateProps` replaces them on another
    /// thread: every access takes `lock`.
    public var data: Data {
        get { lock.withLock { storage } }
        set { lock.withLock { storage = newValue } }
    }

    /// The bytes of `data`. Touched only with `lock` held.
    private var storage: Data
    
    /// A lock for synchronizing access to the model's properties.
    /// Ensures thread-safe operations when reading or writing the encrypted data.
    private let lock = NSLock()
    
    /// An instance of the cryptographic utility used for encryption and decryption.
    /// Provides the encryption/decryption capabilities for securing contact data.
    private let crypto = NeedleTailCrypto()
    
    /// Coding keys for serialization and deserialization.
    /// Uses abbreviated keys to minimize storage overhead while maintaining readability.
    enum CodingKeys: String, CodingKey, Codable & Sendable {
        case id = "a"
        case data = "b"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        storage = try container.decode(Data.self, forKey: .data)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(data, forKey: .data)
    }
    
    /// Asynchronously retrieves the decrypted properties of the contact model, if available.
    ///
    /// This method attempts to decrypt the stored data using the provided symmetric key.
    /// If decryption fails, it returns `nil` instead of throwing an error, making it safe
    /// for scenarios where the key might be incorrect or the data corrupted.
    ///
    /// - Parameter symmetricKey: The symmetric key used for decryption. Must be the same key
    ///   that was used for encryption.
    /// - Returns: The decrypted properties as `UnwrappedProps`, or `nil` if decryption fails.
    ///   The returned object contains all the contact's properties in a readable format.
    public func props(symmetricKey: SymmetricKey) async -> UnwrappedProps? {
        do {
            return try await decryptProps(symmetricKey: symmetricKey)
        } catch {
            return nil
        }
    }
    
    /// A struct representing the unwrapped properties of a contact model.
    ///
    /// This struct contains the decrypted and deserialized contact data. It's used internally
    /// for working with contact properties in a readable format before re-encryption.
    ///
    /// ## Properties
    /// - `secretName`: The contact's secret name for identification
    /// - `configuration`: The contact's user configuration settings
    /// - `metadata`: Additional metadata stored as keyed Foundation Data
    public struct UnwrappedProps: Codable, Sendable {
        /// Coding keys for serialization and deserialization.
        /// Uses abbreviated keys to minimize storage overhead.
        private enum CodingKeys: String, CodingKey, Sendable {
            case secretName = "a"
            case configuration = "b"
            case metadata = "c"
        }
        
        /// The secret name associated with the contact.
        /// Used for secure identification in communications and database operations.
        public let secretName: String
        
        /// The user configuration settings for the contact.
        /// Contains preferences, security settings, and other configuration options.
        public var configuration: UserConfiguration
        
        /// Additional metadata associated with the contact.
        /// Flexible storage for contact-specific information using Foundation Data format.
        public var metadata: [String: Data]
        
        /// Initializes a new instance of `UnwrappedProps`.
        ///
        /// Creates a new unwrapped properties object with the specified contact information.
        ///
        /// - Parameters:
        ///   - secretName: The secret name for the contact
        ///   - configuration: The user configuration settings
        ///   - metadata: Additional metadata as keyed Foundation Data
        public init(
            secretName: String,
            configuration: UserConfiguration,
            metadata: [String: Data]
        ) {
            self.secretName = secretName
            self.configuration = configuration
            self.metadata = metadata
        }
    }
    
    /// Initializes a new instance of `ContactModel` with encrypted properties.
    ///
    /// Creates a new contact model by encrypting the provided properties using the specified
    /// symmetric key. The properties are serialized to Foundation Data before encryption.
    ///
    /// - Parameters:
    ///   - id: The unique identifier for the contact model. Should be a valid UUID.
    ///   - props: The unwrapped properties to be encrypted. Contains all contact information.
    ///   - symmetricKey: The symmetric key used for encryption. Must be kept secure.
    /// - Throws: `PQSError.encryptionFailed` if the encryption process fails.
    public init(
        id: UUID,
        props: UnwrappedProps,
        symmetricKey: SymmetricKey
    ) throws {
        self.id = id
        let data = try BinaryEncoder().encode(Self.asStored(props))
        guard let encryptedData = try crypto.encrypt(data: data, symmetricKey: symmetricKey) else {
            throw PQSError.encryptionFailed
        }
        self.storage = encryptedData
    }

    /// `props` as a record stores them: all of it but the friend's one-time keys.
    ///
    /// The directory's account document lists those, 100 of each kind for a device (about
    /// 210 KB). Whoever starts a session with the friend spends one straight from the
    /// directory, and nothing reads them from a contact. Stored, they made a contact's record
    /// about 216 KB where 6 KB hold it, and a host reads every record to find one contact.
    private static func asStored(_ props: UnwrappedProps) -> UnwrappedProps {
        var props = props
        props.configuration = props.configuration.withoutOneTimeKeys
        return props
    }
    
    /// Initializes a new instance of `ContactModel` with existing encrypted data.
    ///
    /// Creates a contact model from pre-existing encrypted data. This is typically used
    /// when loading contact data from persistent storage.
    ///
    /// - Parameters:
    ///   - id: The unique identifier for the contact model. Should match the original contact ID.
    ///   - data: The encrypted data associated with the contact model. Must be valid encrypted data.
    public init(
        id: UUID,
        data: Data
    ) {
        self.id = id
        self.storage = data
    }
    
    /// Asynchronously decrypts the properties of the contact model.
    ///
    /// Decrypts the stored data using the provided symmetric key and deserializes it into
    /// an `UnwrappedProps` object. This method is thread-safe and handles the decryption
    /// process internally.
    ///
    /// - Parameter symmetricKey: The symmetric key used for decryption. Must be the same key
    ///   that was used for encryption.
    /// - Returns: The decrypted properties as `UnwrappedProps` containing all contact information.
    /// - Throws: `PQSError.decryptionFailed` if decryption fails, or a decoding error if
    ///   the decrypted data cannot be deserialized.
    public func decryptProps(symmetricKey: SymmetricKey) async throws -> UnwrappedProps {
        try lock.withLock { [weak self] in
            guard let self else { throw PQSError.encryptionFailed }
            guard let decrypted = try crypto.decrypt(data: storage, symmetricKey: symmetricKey) else {
                throw PQSError.decryptionFailed
            }
            return try BinaryDecoder().decode(UnwrappedProps.self, from: decrypted)
        }
    }
    
    /// Asynchronously updates the properties of the contact model.
    ///
    /// Updates the contact's properties by encrypting the new data and replacing the existing
    /// encrypted data. This operation is atomic and thread-safe.
    ///
    /// - Parameters:
    ///   - symmetricKey: The symmetric key used for encryption. Must be kept secure.
    ///   - props: The new unwrapped properties to be set. Replaces all existing properties.
    /// - Returns: The updated decrypted properties as `UnwrappedProps` for verification.
    /// - Throws: `PQSError.encryptionFailed` if encryption fails, or other errors from
    ///   the serialization process.
    public func updateProps(symmetricKey: SymmetricKey, props: UnwrappedProps) async throws -> UnwrappedProps? {
        let data = try BinaryEncoder().encode(Self.asStored(props))
        do {
            try lock.withLock { [weak self] in
                guard let self else { throw PQSError.encryptionFailed }
                guard let encryptedData = try crypto.encrypt(data: data, symmetricKey: symmetricKey) else {
                    throw PQSError.encryptionFailed
                }
                self.storage = encryptedData
            }
            return try await decryptProps(symmetricKey: symmetricKey)
        } catch {
            throw error
        }
    }
    
    /// Asynchronously updates the metadata of the contact model using the provided symmetric key.
    ///
    /// Updates a specific metadata key with new data while preserving all other contact properties.
    /// This method is useful for updating individual pieces of metadata without affecting
    /// the rest of the contact information.
    ///
    /// - Parameters:
    ///   - symmetricKey: The symmetric key used for encryption and decryption.
    ///   - metadata: The new metadata to be set. Will replace the existing metadata for the specified key.
    ///   - key: The key under which the metadata will be stored. Must be a valid string.
    /// - Returns: The updated decrypted properties as `UnwrappedProps` for verification.
    /// - Throws: Various errors if decryption, encryption, or serialization fails.
    public func updatePropsMetadata(symmetricKey: SymmetricKey, metadata: Data, with key: String) async throws -> UnwrappedProps? {
        try changePropsMetadata(symmetricKey: symmetricKey, key: key) { _ in (metadata, ()) }.props
    }

    /// Reads the value stored under one metadata key, lets `change` work out its replacement and
    /// writes the record back, all in one hold of the lock.
    ///
    /// With the lock released between the read and the write, two callers setting different keys
    /// at the same moment each wrote the record back without the other's key. A caller that
    /// works out a key's new value from its stored one must do that in `change`: worked out from
    /// an earlier read, it overwrites a write to the same key that landed in between.
    ///
    /// `change` runs while the lock is held, so it must not use this contact.
    ///
    /// - Parameters:
    ///   - symmetricKey: The symmetric key used for encryption and decryption.
    ///   - key: The metadata key to change.
    ///   - change: Receives the stored value, nil when the key is not set, and returns the value
    ///     to store with anything the caller wants back. Nothing is written when it throws.
    /// - Returns: The record as written, and what `change` handed back.
    package func changePropsMetadata<Outcome>(
        symmetricKey: SymmetricKey,
        key: String,
        _ change: (_ stored: Data?) throws -> (metadata: Data, outcome: Outcome)
    ) throws -> (props: UnwrappedProps, outcome: Outcome) {
        try lock.withLock {
            guard let decrypted = try crypto.decrypt(data: storage, symmetricKey: symmetricKey) else {
                throw PQSError.decryptionFailed
            }
            // A record stored with the friend's one-time keys is written back without them.
            var props = Self.asStored(try BinaryDecoder().decode(UnwrappedProps.self, from: decrypted))
            let changed = try change(props.metadata[key])
            props.metadata[key] = changed.metadata
            guard let encryptedData = try crypto.encrypt(data: BinaryEncoder().encode(props), symmetricKey: symmetricKey) else {
                throw PQSError.encryptionFailed
            }
            storage = encryptedData
            return (props, changed.outcome)
        }
    }
    
    /// Creates a decrypted model of the specified type from the contact properties.
    ///
    /// This method creates a decrypted `Contact` object from the encrypted contact model.
    /// It's useful for converting the secure model back to a regular contact object for
    /// use in the application layer.
    ///
    /// - Parameters:
    ///   - of: The type of the model to create, which must conform to `Sendable` and `Codable`.
    ///     Currently supports `Contact` type.
    ///   - symmetricKey: The symmetric key used for decryption.
    /// - Returns: An instance of the specified type populated with the decrypted properties.
    /// - Throws: `Errors.propsError` if decryption fails, or other errors from the conversion process.
    public func makeDecryptedModel<T: Sendable & Codable>(of _: T.Type, symmetricKey: SymmetricKey) async throws -> T {
        guard let props = await props(symmetricKey: symmetricKey) else {
            throw Errors.propsError
        }
        let model = Contact(
            id: id,
            secretName: props.secretName,
            configuration: props.configuration,
            metadata: props.metadata
        )
        guard let typed = model as? T else { throw PQSError.propsError }
        return typed
    }
    
    /// Asynchronously updates the contact's metadata.
    ///
    /// Updates the contact's metadata with new information, merging it with existing metadata
    /// if present. This method specifically handles `ContactMetadata` objects and provides
    /// intelligent merging of properties.
    ///
    /// - Parameters:
    ///   - metadata: The new contact metadata to be updated. Only non-nil properties will be updated.
    ///   - symmetricKey: The symmetric key used for encryption and decryption.
    /// - Returns: The updated decrypted properties as `UnwrappedProps` for verification.
    /// - Throws: `Errors.propsError` if decryption fails, or other errors from the update process.
    public func updateContact(_ metadata: ContactMetadata, symmetricKey: SymmetricKey) async throws -> UnwrappedProps? {
        guard await props(symmetricKey: symmetricKey) != nil else {
            throw Errors.propsError
        }
        
        // The merge runs in the same hold of the lock as the write. Merged from an earlier read,
        // two calls changing different details at the same moment each wrote the details back
        // without the other's change.
        return try changePropsMetadata(symmetricKey: symmetricKey, key: "contactMetadata") { stored in
            var contactMetadata: ContactMetadata
            if let contactData = stored, !contactData.isEmpty {
                // Decode the existing metadata
                contactMetadata = try BinaryDecoder().decode(ContactMetadata.self, from: contactData)
                // Update properties only if they are not nil
                if let status = metadata.status {
                    contactMetadata.status = status
                }
                if let nickname = metadata.nickname {
                    contactMetadata.nickname = nickname
                }
                if let firstName = metadata.firstName {
                    contactMetadata.firstName = firstName
                }
                if let lastName = metadata.lastName {
                    contactMetadata.lastName = lastName
                }
                if let email = metadata.email {
                    contactMetadata.email = email
                }
                if let image = metadata.image {
                    contactMetadata.image = image
                }
            } else {
                contactMetadata = ContactMetadata(
                    status: metadata.status,
                    nickname: metadata.nickname,
                    firstName: metadata.firstName,
                    lastName: metadata.lastName,
                    email: metadata.email,
                    image: metadata.image
                )
            }
        
            // Encode the updated metadata
            return (try BinaryEncoder().encode(contactMetadata), ())
        }.props
    }
    
    /// An enumeration representing possible errors that can occur within the `ContactModel`.
    ///
    /// Defines the specific error types that can be thrown by the contact model operations.
    private enum Errors: Error, LocalizedError {
        /// Indicates an error occurred while retrieving or updating properties.
        /// This typically happens when decryption fails or properties cannot be accessed.
        case propsError
        
        public var errorDescription: String? {
            "Error occurred while retrieving or updating properties"
        }
        
        public var failureReason: String? {
            "Decryption failed or properties cannot be accessed"
        }
    }
}

extension UserConfiguration {
    /// This account document as a contact keeps it: the account's signing key and its devices,
    /// without the account's one-time keys (see `ContactModel`, which stores none).
    package var withoutOneTimeKeys: UserConfiguration {
        var document = self
        document.signedOneTimePublicKeys.removeAll()
        document.signedMLKEMOneTimePublicKeys.removeAll()
        return document
    }
}
