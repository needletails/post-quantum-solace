//
//  SessionEvents.swift
//  post-quantum-solace
//
//  Created by Cole M on 2025-04-19.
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

import Foundation
import NeedleTailLogger
import SessionModels
import Crypto
import BinaryCodable


/// Returns the more "settled" of two `FriendshipMetadata` records when reconciling
/// concurrent updates (e.g. an out-of-order `synchronizeContacts` carrying stale
/// `pending`/`requested` state arriving after a faster `friendshipStateRequest`
/// already moved the relationship to `accepted`/`blocked`/`rejected`).
///
/// "Settled" priority is derived from `myState`:
/// - `.pending` / `.requested` → transient
/// - everything else → settled (block/unblock/accept/reject variants)
///
/// When both sides are at the same settlement tier we keep `passed`, preserving the
/// caller's explicit intent for inbound `friendshipStateRequest` packets.
/// `pending`/`requested` are transient handshake states; everything else
/// (accept/reject/block variants) is a settled relationship outcome.
func isTransientFriendshipState(_ state: FriendshipMetadata.State) -> Bool {
    switch state {
    case .pending, .requested:
        return true
    case .accepted, .rejected, .rejectedByOther, .mutuallyRejected,
            .blocked, .blockedByOther, .unblocked:
        return false
    }
}

func preferSettledFriendshipMetadata(
    passed: FriendshipMetadata,
    stored: FriendshipMetadata
) -> FriendshipMetadata {
    // Sync packets are gossip, not intent: a stale snapshot carrying blank
    // `pending` must not cancel an outstanding request (requester side) or
    // dismiss an accept prompt (recipient side). Intentional resets travel as
    // explicit `friendshipStateRequest` packets and merge via
    // `preferInboundFriendshipMetadata`, which does honor them.
    if stored.myState == .requested && passed.myState == .pending {
        return stored
    }
    if stored.theirState == .requested && passed.theirState == .pending {
        return stored
    }
    // A transient snapshot never downgrades a settled outcome (accepted,
    // blocked, rejected). Settled-to-settled transitions (e.g. a sibling
    // device syncing a block over an accepted friendship) pass through.
    if isTransientFriendshipState(passed.myState) && !isTransientFriendshipState(stored.myState) {
        return stored
    }
    return passed
}

/// Merges an inbound peer `friendshipStateRequest` with local disk truth.
///
/// Explicit friendship packets carry user intent, so peer-driven transitions
/// (request, accept, block, reject, symmetric reset) apply — but replayed
/// transient packets must not downgrade a settled relationship, and nothing
/// a peer sends can override a block that this user initiated.
func preferInboundFriendshipMetadata(
    passed: FriendshipMetadata,
    stored: FriendshipMetadata
) -> FriendshipMetadata {
    // Only this user's own unblock action may lift a block they initiated.
    if stored.myState == .blocked {
        return stored
    }
    // Server-reported block sync (or peer block packet) must surface
    // `blockedByOther` even when local state still looks pending/requested.
    if passed.myState == .blockedByOther || passed.theirState == .blocked {
        return passed
    }
    // A symmetric pending/pending packet is only ever produced by an intentional
    // `resetToPendingState` (cancel request / unfriend); replays of the original
    // request arrive as (pending, requested) after the perspective swap.
    if passed.myState == .pending && passed.theirState == .pending {
        return passed
    }
    // Peer accepted us (including accept-after-delete and unblock-restore). The
    // peer may only assert its own side of the relationship: our side is local
    // truth. Acceptance completes a request we made; it cannot flip a rejection
    // we recorded, and `ourState` is recomputed rather than taken from the wire.
    if passed.ourState == .accepted && stored.ourState != .accepted {
        var merged = stored
        merged.theirState = passed.theirState
        if stored.myState == .requested || stored.myState == .accepted {
            merged.myState = .accepted
        }
        merged.updateOurState()
        return merged
    }
    // Peer (re-)requested us; idempotent when the prompt is already showing.
    if passed.theirState == .requested && stored.ourState != .accepted {
        return passed
    }
    if stored.ourState == .accepted {
        // A fully transient packet reaching an accepted relationship is the
        // server's offline spool replaying the original request — drop it.
        // Settled peer actions (block, reject) still carry intent and apply.
        if isTransientFriendshipState(passed.myState) && isTransientFriendshipState(passed.theirState) {
            return stored
        }
        return passed
    }
    return preferSettledFriendshipMetadata(passed: passed, stored: stored)
}

public enum FriendshipMetadataConflictPolicy: Sendable {
    case preferSettled
    case incoming
    case inboundFriendship
    
    func resolve(passed: FriendshipMetadata, stored: FriendshipMetadata) -> FriendshipMetadata {
        let resolved: FriendshipMetadata
        switch self {
        case .preferSettled:
            resolved = preferSettledFriendshipMetadata(passed: passed, stored: stored)
        case .incoming:
            resolved = passed
        case .inboundFriendship:
            resolved = preferInboundFriendshipMetadata(passed: passed, stored: stored)
        }
        var merged = resolved
        if stored.myState != .blocked {
            merged.sealedDeliveryToken = passed.sealedDeliveryToken ?? stored.sealedDeliveryToken
        }
        return merged
    }
}

/// A protocol that defines methods for handling session events in a post-quantum secure messaging system.
///
/// The `ContactService` protocol provides a comprehensive interface for managing session-related operations
/// including contact management, friendship state changes, message delivery tracking, and communication
/// synchronization. This protocol is designed to work with encrypted, secure messaging systems that
/// implement post-quantum cryptography.
///
/// ## Key Features
/// - **Contact Management**: Add, update, and manage contacts with metadata
/// - **Friendship States**: Handle complex friendship state transitions (pending, requested, accepted, blocked, etc.)
/// - **Message Operations**: Edit messages and track delivery states
/// - **Communication Sync**: Synchronize communication channels between contacts
/// - **Metadata Management**: Request and handle contact metadata
///
/// ## Usage
/// ```swift
/// // Example: Adding contacts to a session
/// try await sessionEvents.addContacts(
///     contactInfos,
///     sessionContext: context,
///     cache: store,
///     transport: transport,
///     receiver: receiver,
///     sessionDelegate: delegate,
///     symmetricKey: key,
///     logger: logger
/// )
///
/// // Example: Requesting friendship state change
/// try await sessionEvents.requestFriendshipStateChange(
///     state: .requested,
///     contact: contact,
///     cache: store,
///     receiver: receiver,
///     sessionDelegate: delegate,
///     symmetricKey: key,
///     logger: logger
/// )
/// ```
///
/// ## Thread Safety
/// This protocol is marked as `Sendable`, ensuring thread-safe usage across concurrent contexts.
///
/// ## Error Handling
/// All methods in this protocol can throw errors. Implement proper error handling to manage
/// failures gracefully. Common errors include initialization failures, missing data, and network issues.
package protocol ContactService: Sendable {
    /// Adds contacts to the session and establishes communication channels.
    ///
    /// This method processes an array of contact information, filters out existing contacts,
    /// creates new contact records, establishes communication models, and synchronizes
    /// with the network layer.
    ///
    /// ## Process Flow
    /// 1. Filters out contacts that already exist in the cache
    /// 2. Retrieves user configuration for each new contact
    /// 3. Creates `Contact` and `ContactModel` instances
    /// 4. Establishes communication models with shared identifiers
    /// 5. Requests metadata from new contacts
    /// 6. Sends communication synchronization requests
    /// 7. Requests current user's metadata
    ///
    /// - Parameters:
    ///   - contactInfos: An array of `SharedContactInfo` containing contact information to be added.
    ///     Each contact info should include a unique secret name and metadata.
    ///   - sessionContext: The context of the current session, providing user-specific information
    ///     including the current user's secret name and session configuration.
    ///   - cache: The `PQSPersistenceHost` used for caching contacts and communications.
    ///     This provides persistent storage for contact and communication data.
    ///   - transport: The `PQSNetworkHost` used for communication with other devices.
    ///     This handles network operations and user configuration retrieval.
    ///   - receiver: The `MessageStoreObserver` that will handle events related to contact creation
    ///     and updates. This notifies the UI layer of changes.
    ///   - sessionDelegate: The `PQSHostDelegate` for managing session-related tasks
    ///     such as metadata requests and communication synchronization.
    ///   - symmetricKey: The symmetric key used for encryption and decryption of sensitive data.
    ///     This ensures all stored data is properly encrypted.
    ///   - logger: The logger for logging events and debugging information.
    ///     This helps with troubleshooting and monitoring.
    ///
    /// - Throws:
    ///   - `PQSError.propsError` if there is an issue with the properties of the communication model.
    ///   - `PQSError.invalidSecretName` if any contact has an invalid secret name.
    ///   - Any other error that may occur during the process, such as network issues or database errors.
    ///
    /// - Note: This method automatically requests the current user's metadata after adding new contacts.
    /// - Important: Ensure all dependencies are properly initialized before calling this method.
    func addContacts(
        _ contactInfos: [SharedContactInfo],
        sessionContext: SessionContext,
        cache: PQSPersistenceHost,
        transport: PQSNetworkHost,
        receiver: MessageStoreObserver,
        sessionDelegate: PQSHostDelegate,
        symmetricKey: SymmetricKey,
        logger: NeedleTailLogger
    ) async throws
    
    /// Updates or creates a contact.
    /// - Parameters:
    ///   - secretName: The secret name of the contact.
    ///   - metadata: The metadata associated with the contact.
    ///   - requestFriendship: A boolean indicating whether to request friendship.
    ///   - sessionContext: The context of the current session.
    ///   - cache: The `PQSPersistenceHost` used for caching.
    ///   - transport: The `PQSNetworkHost` used for communication.
    ///   - receiver: The `MessageStoreObserver` that will handle events.
    ///   - symmetricKey: The symmetric key used for encryption.
    ///   - logger: The logger for logging events.
    /// - Returns: A `ContactModel` representing the updated or created contact.
    /// - Throws: An error if the operation fails.
    ///
    /// Prefer the extension overload that accepts `notifyPeerOfCreation` when the
    /// host must suppress `.contactCreated` (e.g. official inbox ensure).
    func createContact(
        secretName: String,
        metadata: Data,
        friendshipMetadata: FriendshipMetadata?,
        requestFriendship: Bool,
        sessionContext: SessionContext,
        cache: PQSPersistenceHost,
        transport: PQSNetworkHost,
        receiver: MessageStoreObserver,
        symmetricKey: SymmetricKey,
        logger: NeedleTailLogger
    ) async throws -> ContactModel
    
    /// Sends a communication synchronization request.
    /// - Parameters:
    ///   - secretName: The secret name of the contact.
    ///   - sessionContext: The context of the current session.
    ///   - sessionDelegate: The `PQSHostDelegate` for session management.
    ///   - cache: The `PQSPersistenceHost` used for caching.
    ///   - receiver: The `MessageStoreObserver` that will handle events.
    ///   - symmetricKey: The symmetric key used for encryption.
    ///   - logger: The logger for logging events.
    /// - Throws: An error if the operation fails.
    func sendCommunicationSynchronization(
        recipient: MessageRecipient,
        metadata: Data,
        sessionContext: SessionContext,
        sessionDelegate: PQSHostDelegate,
        cache: PQSPersistenceHost,
        receiver: MessageStoreObserver,
        symmetricKey: SymmetricKey,
        logger: NeedleTailLogger
    ) async throws
    
    /// Requests a change in the friendship state for a specific contact.
    ///
    /// This method manages the complete lifecycle of friendship state changes, including:
    /// 1. Validates the current friendship state and prevents invalid transitions.
    /// 2. Updates the friendship metadata using the appropriate state management methods.
    /// 3. Retrieves the symmetric key for encryption.
    /// 4. Updates the friendship metadata based on the requested state.
    /// 5. Notifies the receiver delegate of the metadata change.
    /// 6. Updates the contact in the local cache.
    /// 7. Sends a message to the recipient regarding the friendship state change.
    ///
    /// ## State Transitions
    /// The method maps each requested state to the appropriate `FriendshipMetadata` method:
    /// - `.pending` → `resetToPendingState()` - Resets the friendship to initial state
    /// - `.requested` → `setRequestedState()` - Initiates a friendship request
    /// - `.accepted` → `setAcceptedState()` - Accepts a friendship request
    /// - `.blocked` → `setBlockState(isBlocking: true)` - Current user blocks the other party
    /// - `.blockedByOther` → `setBlockState(isBlocking: false)` - Other party blocks the current user (symmetric / protocol use)
    /// - `.unblocked` → `unblockUser()` - Unblocks the contact and restores its pre-block relationship state when known
    /// - `.rejected`/`.rejectedByOther`/`.mutuallyRejected` → `rejectRequest()` - Rejects the request
    ///
    /// - Parameters:
    ///   - state: The desired friendship state to be set for the contact. This can be one of the following:
    ///     - `.pending`: Indicates that a friend request should be revoked or reset.
    ///     - `.requested`: Indicates that a friend request should be sent.
    ///     - `.accepted`: Indicates that a friend request should be accepted.
    ///     - `.rejected`: Indicates that a friend request should be rejected.
    ///     - `.blocked`: Indicates that the contact should be blocked.
    ///     - `.unblocked`: Indicates that the contact should be unblocked.
    ///   - contact: The `Contact` object representing the contact whose friendship state is being changed.
    ///   - cache: The `PQSPersistenceHost` used for caching contact data.
    ///   - receiver: The `MessageStoreObserver` that will handle contact update events.
    ///   - sessionDelegate: The `PQSHostDelegate` for managing session-related tasks.
    ///   - symmetricKey: The symmetric key used for encryption and decryption of sensitive data.
    ///   - logger: The logger for logging events and debugging information.
    ///
    /// - Throws:
    ///   - `PQSError.databaseNotInitialized`: If the cache is not initialized.
    ///   - `PQSError.sessionNotInitialized`: If the session context is not initialized.
    ///   - `PQSError.cannotFindContact`: If the specified contact cannot be found in the cache.
    ///   - `PQSError.propsError`: If there is an error updating the contact's properties.
    ///   - `PQSError.userIsBlocked`: If the current user is blocked and cannot perform the action.
    ///   - Any other errors that may occur during the process, such as encoding errors or network issues.
    ///
    /// - Important:
    ///   - Ensure that the session and cache are properly initialized before calling this method.
    ///   - The method prevents redundant state changes (e.g., accepting an already accepted friendship).
    ///   - Blocked users cannot perform friendship state changes.
    ///
    /// - Note: This method is asynchronous and should be awaited.
    func requestFriendshipStateChange(
        state: FriendshipMetadata.State,
        contact: Contact,
        cache: PQSPersistenceHost,
        receiver: MessageStoreObserver,
        sessionDelegate: PQSHostDelegate,
        symmetricKey: SymmetricKey,
        logger: NeedleTailLogger
    ) async throws
    
    /// Updates the delivery state of a message.
    /// - Parameters:
    ///   - message: The `EncryptedMessage` whose delivery state is being updated.
    ///   - deliveryState: The new delivery state of the message.
    ///   - messageRecipient: The recipient of the message.
    ///   - allowExternalUpdate: A boolean indicating whether external updates are allowed.
    ///   - sessionDelegate: The `PQSHostDelegate` for session management.
    ///   - cache: The `PQSPersistenceHost` used for caching.
    ///   - receiver: The `MessageStoreObserver` that will handle events.
    ///   - symmetricKey: The symmetric key used for encryption.
    /// - Throws: An error if the operation fails.
    func updateMessageDeliveryState(
        _ message: EncryptedMessage,
        deliveryState: DeliveryState,
        messageRecipient: MessageRecipient,
        allowExternalUpdate: Bool,
        sessionDelegate: PQSHostDelegate,
        cache: PQSPersistenceHost,
        receiver: MessageStoreObserver,
        symmetricKey: SymmetricKey
    ) async throws
    
    /// Sends an acknowledgment that a contact was created.
    /// - Parameters:
    ///   - secretName: The secret name of the recipient contact.
    ///   - sessionDelegate: The `PQSHostDelegate` for session management.
    ///   - logger: The logger for logging events.
    /// - Throws: An error if the operation fails.
    func sendContactCreatedAcknowledgment(
        recipient secretName: String,
        sessionDelegate: PQSHostDelegate,
        logger: NeedleTailLogger
    ) async throws
    
    /// Requests metadata from a contact.
    /// - Parameters:
    ///   - secretName: The secret name of the contact from whom to request metadata.
    ///   - sessionDelegate: The `PQSHostDelegate` for session management.
    ///   - logger: The logger for logging events.
    /// - Throws: An error if the operation fails.
    func requestMetadata(
        from secretName: String,
        sessionDelegate: PQSHostDelegate,
        logger: NeedleTailLogger
    ) async throws
    
    /// Requests the metadata for the current user.
    /// - Parameters:
    ///   - sessionDelegate: The `PQSHostDelegate` for session management.
    ///   - logger: The logger for logging events.
    /// - Throws: An error if the operation fails.
    func requestMyMetadata(
        sessionDelegate: PQSHostDelegate,
        logger: NeedleTailLogger
    ) async throws
    
    /// Edits the current message.
    /// - Parameters:
    ///   - message: The `EncryptedMessage` to be edited.
    ///   - newText: The new text for the message.
    ///   - sessionDelegate: The `PQSHostDelegate` for session management.
    ///   - cache: The `PQSPersistenceHost` used for caching.
    ///   - receiver: The `MessageStoreObserver` that will handle events.
    ///   - symmetricKey: The symmetric key used for encryption.
    ///   - logger: The logger for logging events.
    /// - Throws: An error if the operation fails.
    func editCurrentMessage(
        _ message: EncryptedMessage,
        newText: String,
        sessionDelegate: PQSHostDelegate,
        cache: PQSPersistenceHost,
        receiver: MessageStoreObserver,
        symmetricKey: SymmetricKey,
        logger: NeedleTailLogger
    ) async throws
    
    /// Finds a communication for a specific message recipient.
    /// - Parameters:
    ///   - messageRecipient: The recipient of the message.
    ///   - cache: The `PQSPersistenceHost` used for caching.
    ///   - symmetricKey: The symmetric key used for encryption.
    /// - Returns: A `BaseCommunication` instance associated with the recipient.
    /// - Throws: An error if the operation fails.
    func conversation(
        for messageRecipient: MessageRecipient,
        cache: PQSPersistenceHost,
        symmetricKey: SymmetricKey
    ) async throws -> BaseCommunication
}

package typealias FriendshipService = ContactService

package extension ContactService {
    /// Adds contacts to the session and synchronizes communication.
    ///
    /// This method processes an array of `SharedContactInfo`, filtering out any contacts that already exist in the cache.
    /// For each new contact, it retrieves the user configuration, creates a `Contact` and `ContactModel`,
    /// and updates the communication model. It also requests metadata from the newly added contacts and
    /// sends a communication synchronization request.
    ///
    /// - Parameters:
    ///   - contactInfos: An array of `SharedContactInfo` containing the contact information to be added.
    ///   - sessionContext: The context of the current session, providing user-specific information.
    ///   - cache: The `PQSPersistenceHost` used for caching contacts and communications.
    ///   - transport: The `PQSNetworkHost` used for communication with other devices.
    ///   - receiver: The `MessageStoreObserver` that will handle events related to contact creation.
    ///   - sessionDelegate: The `PQSHostDelegate` for managing session-related tasks.
    ///   - symmetricKey: The symmetric key used for encryption and decryption of sensitive data.
    ///   - logger: The logger for logging events and debugging information.
    ///
    /// - Throws:
    ///   - `PQSError.propsError` if there is an issue with the properties of the communication model.
    ///   - Any other error that may occur during the process, such as issues with fetching contacts,
    ///     creating contacts, or sending requests.
    ///
    /// - Note: This method also requests the current user's metadata after adding the new contacts.
    func addContacts(
        _ contactInfos: [SharedContactInfo],
        sessionContext: SessionContext,
        cache: PQSPersistenceHost,
        transport: PQSNetworkHost,
        receiver: MessageStoreObserver,
        sessionDelegate: PQSHostDelegate,
        symmetricKey: SymmetricKey,
        logger: NeedleTailLogger
    ) async throws {
        let mySecretName = sessionContext.sessionUser.secretName
        let contacts = try await cache.fetchContacts()
        
        // The master sends the whole contact list in one `addContacts` payload, so
        // this loop is the linked child's only chance to adopt each contact. One
        // failing entry (a contact whose account is gone, a one-time-key fetch that
        // fails, a peer send that cannot bootstrap yet) used to abort the batch:
        // every later contact was silently dropped and `requestMyMetadata` below
        // never ran, so the child also never received the account's profile.
        // Process every entry, then report the failures once.
        var failedSecretNames: [String] = []
        
        for contactInfo in contactInfos {
            // Linked-device contact sync can include the local account. Skip it
            // so one self row cannot abort the rest of the batch with error 8.
            if SecretName.areEqual(contactInfo.secretName, mySecretName) {
                continue
            }
            do {
                try await addContact(
                    contactInfo,
                    existingContacts: contacts,
                    mySecretName: mySecretName,
                    sessionContext: sessionContext,
                    cache: cache,
                    transport: transport,
                    receiver: receiver,
                    sessionDelegate: sessionDelegate,
                    symmetricKey: symmetricKey,
                    logger: logger)
            } catch {
                failedSecretNames.append(contactInfo.secretName)
                logger.log(
                    level: .error,
                    message: "addContacts: could not adopt \(contactInfo.secretName); continuing with remaining \(contactInfos.count) entries: \(error)")
            }
        }
        
        // The account profile normally arrives as the master's reply to this request.
        // A linked child now receives that profile before addContacts, on the same
        // inbound lane. Asking again sends requestMetadata while the rest of the
        // master's burst is still decrypting, and the reply fails authentication.
        let profile = sessionContext.sessionUser.metadata
        let named = [profile.status, profile.nickname, profile.firstName, profile.lastName, profile.email, profile.phone].contains {
    ($0 ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false
}
        if named || profile.image?.isEmpty == false {
            logger.log(
                level: .info,
                message: "addContacts: local profile already applied; skipping requestMyMetadata")
        } else {
            try await requestMyMetadata(sessionDelegate: sessionDelegate, logger: logger)
        }
        
        if !failedSecretNames.isEmpty {
            throw PQSError.contactSyncIncomplete(failedSecretNames: failedSecretNames)
        }
    }
    
    /// Adopts one linked-device contact: creates the row if missing, converges its
    /// nickname communication, notifies the UI, then refreshes metadata with the peer.
    private func addContact(
        _ contactInfo: SharedContactInfo,
        existingContacts: [ContactModel],
        mySecretName: String,
        sessionContext: SessionContext,
        cache: PQSPersistenceHost,
        transport: PQSNetworkHost,
        receiver: MessageStoreObserver,
        sessionDelegate: PQSHostDelegate,
        symmetricKey: SymmetricKey,
        logger: NeedleTailLogger
    ) async throws {
        let contactAlreadyExists = await existingContacts.asyncContains { contact in
            await contact.props(symmetricKey: symmetricKey)?.secretName == contactInfo.secretName
        }
        
        // Linked-device sync is also a repair event. A restored or partially
        // synchronized device may already have the contact row but not its
        // nickname communication, so never skip communication convergence.
        if contactAlreadyExists {
            _ = try await updateOrCreateCommunication(
                mySecretName: mySecretName,
                recipient: .nickname(contactInfo.secretName),
                preferredSharedIdentifier: contactInfo.sharedCommunicationId,
                cache: cache,
                receiver: receiver,
                symmetricKey: symmetricKey,
                logger: logger)
            return
        }
        
        let userConfiguration = try await transport.findConfiguration(for: contactInfo.secretName)
        
        let contact = Contact(
            id: UUID(), // Consider using the same UUID for both Contact and ContactModel if they are linked
            secretName: contactInfo.secretName,
            configuration: userConfiguration,
            metadata: contactInfo.metadata)
        
        let contactModel = try ContactModel(
            id: contact.id, // Use the same UUID
            props: .init(
                secretName: contact.secretName,
                configuration: contact.configuration,
                metadata: contact.metadata
            ),
            symmetricKey: symmetricKey
        )
        
        try await cache.createContact(contactModel)
        
        _ = try await updateOrCreateCommunication(
            mySecretName: mySecretName,
            recipient: .nickname(contactInfo.secretName),
            preferredSharedIdentifier: contactInfo.sharedCommunicationId,
            cache: cache,
            receiver: receiver,
            symmetricKey: symmetricKey,
            logger: logger)
        logger.log(level: .debug, message: "Created Communication Model for \(contactInfo.secretName)")
        
        // Notify UI only after the communication shell exists so sidebar loaders
        // can resolve the nickname bundle immediately (QR / friendship inbound).
        try await receiver.createdContact(contact)
        
        // The row is persisted and visible from here on. The two peer sends below are
        // refreshes (the master already supplied the contact's metadata in
        // `contactInfo.metadata`); a bootstrap failure to this one peer must not count
        // as a failed adoption.
        do {
            try await requestMetadata(
                from: contact.secretName,
                sessionDelegate: sessionDelegate,
                logger: logger)
            
            try await sendCommunicationSynchronization(
                recipient: .nickname(contactInfo.secretName),
                sessionContext: sessionContext,
                sessionDelegate: sessionDelegate,
                cache: cache,
                receiver: receiver,
                symmetricKey: symmetricKey,
                logger: logger)
        } catch {
            logger.log(
                level: .warning,
                message: "addContacts: adopted \(contactInfo.secretName) but peer metadata/sync send failed (will converge on next contact event): \(error)")
        }
    }
    
    /// Updates or creates a contact in the local cached database and notifies the client of the changes.
    ///
    /// This method performs the following actions:
    /// 1. Creates a new contact or updates an existing contact in the local cached database.
    /// 2. Notifies the local client that a contact has been created or updated.
    /// 3. Notifies the local client of any changes to the contact's metadata.
    ///
    /// **Important:** After the client is notified of the local contact creation, the method
    /// `requestFriendshipStateChange` must be called to notify the recipient of the friendship request.
    /// This establishes a communication model that allows both parties to communicate with each other.
    ///
    /// - Parameters:
    ///   - secretName: The name of the contact to be added or updated.
    ///   - metadata: A dictionary containing predefined metadata for the contact. This is a base metadata that users can insert metadata into, they are responsible for proper keying and document retieval.
    ///     This can include nicknames and other relevant data. The default value is an empty dictionary.
    ///
    /// - Returns: A `ContactModel` representing the created or updated contact.
    ///
    /// - Throws: An error if the operation fails due to issues such as invalid parameters or database errors.
    /// Protocol-witnessing entry point (3.2.x signature). Forwards with
    /// `notifyPeerOfCreation: true` so existing `ContactService` conformers keep
    /// compiling without adopting the new overload.
    func createContact(
        secretName: String,
        metadata: Data = .init(),
        friendshipMetadata: FriendshipMetadata?,
        requestFriendship: Bool,
        sessionContext: SessionContext,
        cache: PQSPersistenceHost,
        transport: PQSNetworkHost,
        receiver: MessageStoreObserver,
        symmetricKey: SymmetricKey,
        logger: NeedleTailLogger
    ) async throws -> ContactModel {
        try await createContact(
            secretName: secretName,
            metadata: metadata,
            friendshipMetadata: friendshipMetadata,
            requestFriendship: requestFriendship,
            notifyPeerOfCreation: true,
            sessionContext: sessionContext,
            cache: cache,
            transport: transport,
            receiver: receiver,
            symmetricKey: symmetricKey,
            logger: logger,
            friendshipMetadataConflictPolicy: .preferSettled
        )
    }
    
    /// Extension overload: threads `notifyPeerOfCreation` into
    /// `receiver.synchronize`. Not a protocol requirement — additive for 3.3.x.
    func createContact(
        secretName: String,
        metadata: Data = .init(),
        friendshipMetadata: FriendshipMetadata?,
        requestFriendship: Bool,
        notifyPeerOfCreation: Bool = true,
        sessionContext: SessionContext,
        cache: PQSPersistenceHost,
        transport: PQSNetworkHost,
        receiver: MessageStoreObserver,
        symmetricKey: SymmetricKey,
        logger: NeedleTailLogger,
        friendshipMetadataConflictPolicy: FriendshipMetadataConflictPolicy = .preferSettled
    ) async throws -> ContactModel {
        // Use the same canonical form the transport layer applies before
        // handing names to PQS so that lookups against `cache.fetchContacts()`
        // can't miss records whose `secretName` contains IRC-equivalent
        // characters (`[`, `]`, `\`, `~`). Plain `lowercased()` would silently
        // disagree with the stored value in that case.
        let newContactSecretName = SecretName(secretName).rawValue
        let storedMySecretName = sessionContext.sessionUser.secretName
        let mySecretName = SecretName(storedMySecretName).rawValue
        guard !mySecretName.isEmpty else {
            throw PQSError.sessionNotInitialized
        }
        guard !newContactSecretName.isEmpty, newContactSecretName != mySecretName else {
            throw PQSError.invalidSecretName
        }
        
        // Check if the contact already exists. Its record is read, changed and stored as one
        // change (`changingContacts`): a host's change of this contact made at the same moment
        // would otherwise store a record without this friendship state, or this one store a
        // record without the host's value.
        let existing: (contact: Contact, model: ContactModel)? = try await cache.changingContacts {
            guard let foundContact = try await cache.fetchContacts().asyncFirst(where: { await $0.props(symmetricKey: symmetricKey)?.secretName == newContactSecretName }) else { return nil }
            guard let props = await foundContact.props(symmetricKey: symmetricKey) else {
                throw PQSError.propsError
            }
            
            // Simplified metadata handling
            let configuration = props.configuration
            let storedFriendshipMetadata: FriendshipMetadata?
            if let metadata = props.metadata["friendshipMetadata"] {
                storedFriendshipMetadata = try? BinaryDecoder().decode(FriendshipMetadata.self, from: metadata)
            } else {
                storedFriendshipMetadata = nil
            }
            
            // Prefer the *more settled* of (passed, stored) so an out-of-order
            // `synchronizeContacts` message (which still carries the old pending/
            // requested state) can't downgrade an already accepted/blocked/rejected
            // relationship that the local device learned about first via a faster
            // path. A pre-existing contact may also legitimately lack metadata
            // entirely (e.g. bootstrapped via `synchronizeContacts` from a sibling
            // device or migrated from an older client); falling back to a fresh
            // record lets the rest of the flow proceed instead of aborting with
            // `missingMetadata`.
            let resolvedFriendshipMetadata: FriendshipMetadata = {
                switch (friendshipMetadata, storedFriendshipMetadata) {
                case let (.some(passed), .some(stored)):
                    return friendshipMetadataConflictPolicy.resolve(passed: passed, stored: stored)
                case let (.some(passed), .none):
                    return passed
                case let (.none, .some(stored)):
                    return stored
                case (.none, .none):
                    return FriendshipMetadata()
                }
            }()
            let updatedProps = try await foundContact.updatePropsMetadata(
                symmetricKey: symmetricKey,
                metadata: try BinaryEncoder().encode(resolvedFriendshipMetadata),
                with: "friendshipMetadata")
            
            guard let updatedMetadata = updatedProps?.metadata else {
                throw PQSError.propsError
            }
            
            let updatedContact = Contact(
                id: foundContact.id,
                secretName: newContactSecretName,
                configuration: configuration,
                metadata: updatedMetadata
            )
            
            let contactModel = try ContactModel(
                id: updatedContact.id, // Use the same UUID
                props: .init(
                    secretName: updatedContact.secretName,
                    configuration: updatedContact.configuration,
                    metadata: updatedContact.metadata
                ),
                symmetricKey: symmetricKey
            )
            
            try await cache.updateContact(contactModel)
            return (updatedContact, contactModel)
        }
        if let (updatedContact, contactModel) = existing {
            
            // Contact and communication rows can arrive independently on linked
            // devices, and a best-effort delete can leave only the contact row.
            // Repair the communication shell before notifying the UI or starting
            // friendship synchronization.
            _ = try await updateOrCreateCommunication(
                mySecretName: storedMySecretName,
                recipient: .nickname(newContactSecretName),
                cache: cache,
                receiver: receiver,
                symmetricKey: symmetricKey,
                logger: logger)
            try await receiver.updateContact(updatedContact)
            
            // Mirror the new-contact branch: when a UI add (re-)requests friendship,
            // ensure a request actually goes out. Without this, re-adding a contact
            // that was created by side-channel sync would update local state but
            // never reach the recipient. `requestFriendshipStateChange` already
            // guards against re-spamming `.accepted`/`.rejected` peers.
            if requestFriendship {
                try await receiver.synchronize(
                    contact: updatedContact,
                    requestFriendship: true,
                    notifyPeerOfCreation: notifyPeerOfCreation)
            }
            return contactModel
        } else {
            var userConfiguration = try await transport.findConfiguration(for: newContactSecretName)
            // Not needed on the contact level
            userConfiguration.signedMLKEMOneTimePublicKeys.removeAll()
            userConfiguration.signedOneTimePublicKeys.removeAll()
            
            var built: [String: Data] = [:]
            built["contactMetadata"] = metadata
            if let friendshipMetadata {
                built["friendshipMetadata"] = try BinaryEncoder().encode(friendshipMetadata)
            }
            
            let contact = Contact(
                id: UUID(), // Consider using the same UUID for both Contact and ContactModel if they are linked
                secretName: newContactSecretName,
                configuration: userConfiguration,
                metadata: built)
            
            let contactModel = try ContactModel(
                id: contact.id, // Use the same UUID
                props: .init(
                    secretName: contact.secretName,
                    configuration: contact.configuration,
                    metadata: contact.metadata),
                symmetricKey: symmetricKey
            )
            
            try await cache.createContact(contactModel)
            
            _ = try await updateOrCreateCommunication(
                mySecretName: storedMySecretName,
                recipient: .nickname(newContactSecretName),
                cache: cache,
                receiver: receiver,
                symmetricKey: symmetricKey,
                logger: logger)
            
            // Notify UI only after the communication shell exists so sidebar loaders
            // can resolve the nickname bundle immediately (QR scan / inbound friendship).
            try await receiver.createdContact(contact)
            
            try await receiver.synchronize(
                contact: contact,
                requestFriendship: requestFriendship,
                notifyPeerOfCreation: notifyPeerOfCreation)
            
            return contactModel
        }
    }
    
    // For Contact to Contact Communication Synchronization
    
    /// Updates or creates a communication model between two contacts.
    ///
    /// This method checks if a communication model already exists for the given secret names.
    /// If it exists, it updates the model; if not, it creates a new one.
    /// It also assigns a shared identifier if it is not already present.
    ///
    /// - Parameters:
    ///   - mySecretName: The secret name of the current user.
    ///   - theirSecretName: The secret name of the contact with whom to synchronize communication.
    ///   - cache: The `PQSPersistenceHost` used for caching communication models.
    ///   - receiver: The `MessageStoreObserver` that will handle events related to communication updates.
    ///   - symmetricKey: The symmetric key used for encryption and decryption of sensitive data.
    ///   - logger: The logger for logging events and debugging information.
    ///
    /// - Returns: An optional `String` representing the shared identifier if it was created; otherwise, `nil`.
    /// - Throws:
    ///   - `PQSError.cannotFindCommunication` if the communication model cannot be found or created.
    ///   - `PQSError.propsError` if there is an issue with the properties of the communication model.
    private func updateOrCreateCommunication(
        mySecretName: String,
        recipient: MessageRecipient,
        preferredSharedIdentifier: UUID? = nil,
        cache: PQSPersistenceHost,
        receiver: MessageStoreObserver,
        symmetricKey: SymmetricKey,
        logger: NeedleTailLogger
    ) async throws -> String? {
        var communicationModel: BaseCommunication?
        var shouldUpdateCommunication = false
        var members: Set<String> = []
        var membersToUpdate: Set<String> = []
        
        switch recipient {
        case .nickname(let theirSecretName):
            guard !SecretName(theirSecretName).rawValue.isEmpty,
                  !SecretName.areEqual(theirSecretName, mySecretName) else {
                throw PQSError.invalidSecretName
            }
            members = [mySecretName, theirSecretName]
            membersToUpdate = Set(members.filter { $0 != mySecretName })
        case .channel(_):
            break
        default:
            return nil
        }
        do {
            communicationModel = try await conversation(
                cache: cache,
                communicationType: recipient,
                symmetricKey: symmetricKey)
            logger.log(level: .info, message: "Found Communication Model")
            shouldUpdateCommunication = true
        } catch {
            logger.log(level: .info, message: "Creating Communication Model")
            // Create communication model
            communicationModel = try await createCommunicationModel(
                recipients: members,
                communicationType: recipient,
                symmetricKey: symmetricKey)
        }
        
        guard let communicationModel else {
            throw PQSError.cannotFindCommunication
        }
        guard var props = await communicationModel.props(symmetricKey: symmetricKey) else {
            throw PQSError.propsError
        }
        
        if case .channel(_) = recipient {
            members = props.members
            membersToUpdate = Set(props.members.filter { $0 != mySecretName })
        }
        
        if props.sharedId == nil {
            let sharedIdentifier = preferredSharedIdentifier ?? UUID()
            props.sharedId = sharedIdentifier
            
            _ = try await communicationModel.updateProps(symmetricKey: symmetricKey, props: props)
            if shouldUpdateCommunication {
                try await cache.updateCommunication(communicationModel)
                await receiver.updatedCommunication(communicationModel, members: membersToUpdate)
                logger.log(level: .info, message: "Updated Communication Model")
            } else {
                try await cache.createCommunication(communicationModel)
                await receiver.updatedCommunication(communicationModel, members: membersToUpdate)
                logger.log(level: .info, message: "Created Communication Model")
            }
            return sharedIdentifier.uuidString
        } else {
            logger.log(level: .info, message: "Shared Id already exists")
            return props.sharedId?.uuidString
        }
    }
    
    /// Sends a communication synchronization request to a specified contact.
    ///
    /// This method initiates a synchronization process for communication with the specified contact.
    /// It first checks that the contact is not the current user, then updates or creates the communication model
    /// before sending the synchronization request to the session delegate.
    ///
    /// - Parameters:
    ///   - secretName: The secret name of the contact to synchronize communication with.
    ///   - sessionContext: The context of the current session, providing user-specific information.
    ///   - sessionDelegate: The `PQSHostDelegate` for managing session-related tasks.
    ///   - cache: The `PQSPersistenceHost` used for caching communication models.
    ///   - receiver: The `MessageStoreObserver` that will handle events related to communication updates.
    ///   - symmetricKey: The symmetric key used for encryption and decryption of sensitive data.
    ///   - logger: The logger for logging events and debugging information.
    ///
    /// - Throws:
    ///   - `PQSError.invalidSecretName` if the provided secret name matches the current user's secret name.
    ///   - Any error that may occur during the process, such as issues with updating or creating the communication model.
    func sendCommunicationSynchronization(
        recipient: MessageRecipient,
        metadata: Data = .init(),
        sessionContext: SessionContext,
        sessionDelegate: PQSHostDelegate,
        cache: PQSPersistenceHost,
        receiver: MessageStoreObserver,
        symmetricKey: SymmetricKey,
        logger: NeedleTailLogger
    ) async throws {
        logger.log(level: .debug, message: "Sending communication synchronization to \(recipient)")
        let mySecretName = sessionContext.sessionUser.secretName
        
        guard let sharedIdentifier = try await updateOrCreateCommunication(
            mySecretName: mySecretName,
            recipient: recipient,
            cache: cache,
            receiver: receiver,
            symmetricKey: symmetricKey,
            logger: logger
        ) else {
            return
        }
        
        try await sessionDelegate.synchronizeCommunication(
            recipient: recipient,
            sharedIdentifier: sharedIdentifier,
            metadata: metadata)
        logger.log(level: .debug, message: "Sent communication synchronization")
    }
    
    /// Requests a change in the friendship state for a specific contact.
    ///
    /// This method manages the complete lifecycle of friendship state changes, including:
    /// 1. Validates the current friendship state and prevents invalid transitions.
    /// 2. Updates the friendship metadata using the appropriate state management methods.
    /// 3. Retrieves the symmetric key for encryption.
    /// 4. Updates the friendship metadata based on the requested state.
    /// 5. Notifies the receiver delegate of the metadata change.
    /// 6. Updates the contact in the local cache.
    /// 7. Sends a message to the recipient regarding the friendship state change.
    ///
    /// ## State Transitions
    /// The method maps each requested state to the appropriate `FriendshipMetadata` method:
    /// - `.pending` → `resetToPendingState()` - Resets the friendship to initial state
    /// - `.requested` → `setRequestedState()` - Initiates a friendship request
    /// - `.accepted` → `setAcceptedState()` - Accepts a friendship request
    /// - `.blocked` → `setBlockState(isBlocking: true)` - Current user blocks the other party
    /// - `.blockedByOther` → `setBlockState(isBlocking: false)` - Other party blocks the current user (symmetric / protocol use)
    /// - `.unblocked` → `unblockUser()` - Unblocks the contact and restores its pre-block relationship state when known
    /// - `.rejected`/`.rejectedByOther`/`.mutuallyRejected` → `rejectRequest()` - Rejects the request
    ///
    /// - Parameters:
    ///   - state: The desired friendship state to be set for the contact. This can be one of the following:
    ///     - `.pending`: Indicates that a friend request should be revoked or reset.
    ///     - `.requested`: Indicates that a friend request should be sent.
    ///     - `.accepted`: Indicates that a friend request should be accepted.
    ///     - `.rejected`: Indicates that a friend request should be rejected.
    ///     - `.blocked`: Indicates that the contact should be blocked.
    ///     - `.unblocked`: Indicates that the contact should be unblocked.
    ///   - contact: The `Contact` object representing the contact whose friendship state is being changed.
    ///   - cache: The `PQSPersistenceHost` used for caching contact data.
    ///   - receiver: The `MessageStoreObserver` that will handle contact update events.
    ///   - sessionDelegate: The `PQSHostDelegate` for managing session-related tasks.
    ///   - symmetricKey: The symmetric key used for encryption and decryption of sensitive data.
    ///   - logger: The logger for logging events and debugging information.
    ///
    /// - Throws:
    ///   - `PQSError.databaseNotInitialized`: If the cache is not initialized.
    ///   - `PQSError.sessionNotInitialized`: If the session context is not initialized.
    ///   - `PQSError.cannotFindContact`: If the specified contact cannot be found in the cache.
    ///   - `PQSError.propsError`: If there is an error updating the contact's properties.
    ///   - `PQSError.userIsBlocked`: If the current user is blocked and cannot perform the action.
    ///   - Any other errors that may occur during the process, such as encoding errors or network issues.
    ///
    /// - Important:
    ///   - Ensure that the session and cache are properly initialized before calling this method.
    ///   - The method prevents redundant state changes (e.g., accepting an already accepted friendship).
    ///   - Blocked users cannot perform friendship state changes.
    ///
    /// - Note: This method is asynchronous and should be awaited.
    func requestFriendshipStateChange(
        state: FriendshipMetadata.State,
        contact: Contact,
        cache: PQSPersistenceHost,
        receiver: MessageStoreObserver,
        sessionDelegate: PQSHostDelegate,
        symmetricKey: SymmetricKey,
        logger: NeedleTailLogger
    ) async throws {
        logger.log(level: .info, message: "Requesting friendship state change for \(contact.secretName) to state \(state).")
        
        // The record is read, changed and stored as one change (`changingContacts`). A host's
        // change of this contact made at the same moment would otherwise store a record without
        // this state, or this one store a record without the host's value.
        let (foundContact, change) = try await cache.changingContacts {
            guard let foundContact = try await cache.fetchContacts().asyncFirst(where: { await $0.props(symmetricKey: symmetricKey)?.secretName == contact.secretName }) else { throw PQSError.cannotFindContact }
        
            // The new state is worked out inside the contact's lock, from the state stored at that
            // moment. Worked out from an earlier read, a second change to this contact could land in
            // between and be overwritten by a state that never took it into account.
            let change = try foundContact.changePropsMetadata(symmetricKey: symmetricKey, key: "friendshipMetadata") { stored in
                var currentMetadata: FriendshipMetadata
                // Prefer cache metadata so we branch from DB truth; the UI `contact` can lag behind.
                if let friendshipData = stored, !friendshipData.isEmpty {
                    currentMetadata = try BinaryDecoder().decode(FriendshipMetadata.self, from: friendshipData)
                } else if let friendshipData = contact.metadata["friendshipMetadata"], !friendshipData.isEmpty {
                    currentMetadata = try BinaryDecoder().decode(FriendshipMetadata.self, from: friendshipData)
                } else {
                    currentMetadata = FriendshipMetadata()
                }

                // Capture the pre-transition state so we can compute the server-side
                // block/unblock flag from intent rather than the post-transition state.
                // (newer metadata may restore `.accepted`, while older metadata may fall
                // back to `.pending`, so the post-transition state is not a reliable
                // signal for the server-side unblock packet.)
                let priorMyState = currentMetadata.myState
                let priorTheirState = currentMetadata.theirState
                let wasBlocked = (priorMyState == .blocked || priorTheirState == .blocked)
        
                // Throw a typed error rather than silently `return`ing so the UI can
                // surface a banner explaining why the action did nothing — the previous
                // silent no-op masked legitimate user feedback (e.g. tapping "Add" on
                // someone who'd already accepted, or trying to re-request a contact
                // who'd previously declined).
                if currentMetadata.ourState == .accepted && (state == .accepted || state == .requested) {
                    throw FriendshipRequestError.alreadyAccepted
                }
                // `myState == .rejected` means the *other* party rejected this user.
                // Allow defensive actions (block / unblock / cancel) but block re-
                // requesting someone who already declined so the rejected user can't
                // spam the rejecter.
                if currentMetadata.myState == .rejected && state == .requested {
                    throw FriendshipRequestError.previouslyRejectedByContact
                }
                switch state {
                case .pending:
                    currentMetadata.resetToPendingState()
                case .requested:
                    currentMetadata.setRequestedState()
                case .accepted:
                    currentMetadata.setAcceptedState()
                case .blocked:
                    currentMetadata.setBlockState(isBlocking: true)
                case .blockedByOther:
                    currentMetadata.setBlockState(isBlocking: false)
                case .unblocked:
                    // Was `setAcceptedState()`, which silently re-friended a previously
                    // blocked contact and (because the post-transition `theirState`
                    // became `.accepted`) suppressed the server-side unblock packet.
                    // `unblockUser()` restores the pre-block relationship when newer
                    // metadata contains that history, and falls back to pending for
                    // older metadata. The explicit `wasBlocked` flag below tells the
                    // server to drop its block entry.
                    currentMetadata.unblockUser()
                case .rejectedByOther, .mutuallyRejected, .rejected:
                    currentMetadata.rejectRequest()
                }
        
                let metadata = try BinaryEncoder().encode(currentMetadata)
                return (metadata, (metadata, currentMetadata, wasBlocked))
            }

            // `updatePropsMetadata` mutated `foundContact` in place (reference type),
            // so persisting the same instance writes the new friendship state through.
            try await cache.updateContact(foundContact)
            return (foundContact, change)
        }
        let updatedProps = change.props
        let (metadata, currentMetadata, wasBlocked) = change.outcome
        
        // Use cache-truth identity/config so downstream bundle matching and metadata
        // refresh listeners compare against the canonical contact record.
        let updatedContact = Contact(
            id: foundContact.id,
            secretName: updatedProps.secretName,
            configuration: updatedProps.configuration,
            metadata: updatedProps.metadata
        )
        
        try await receiver.updateContact(updatedContact)
        
        func convertBoolToData(_ value: Bool) -> Data {
            // Convert Bool to UInt8 (0 for false, 1 for true)
            let byte: UInt8 = value ? 1 : 0
            // Create Data from the byte
            return Data([byte])
        }
        
        // Derive the server block/unblock flag from the requested transition rather
        // than from the resulting metadata so unblock still produces an
        // explicit `false` packet for the server to act on.
        //
        // `senderCanDeliver` consults the *recipient's* `blockedUsers`, so a stale
        // server block left after delete/re-add must be cleared by the party that
        // owns the list. Friendship re-establishment packets always carry
        // `blockData=false` so the sender drops any lingering block entry for the
        // peer before the relationship packet is routed (e.g. nudge `.requested`
        // clears `nudge.blockedUsers[echo]` so echo's later `.accepted` can deliver).
        var blockUnblockData: Data?
        switch state {
        case .blocked:
            blockUnblockData = convertBoolToData(true)
        case .unblocked:
            if wasBlocked {
                blockUnblockData = convertBoolToData(false)
            }
        case .requested, .accepted, .pending:
            blockUnblockData = convertBoolToData(false)
        default:
            break
        }
        
        // Transport
        try await sessionDelegate.requestFriendshipStateChange(
            recipient: .nickname(contact.secretName),
            blockData: blockUnblockData,
            metadata: metadata,
            currentState: currentMetadata.myState)
        
        if state == .accepted {
            try await receiver.pushContactMetadata(to: contact.secretName)
        }
        
        logger.log(level: .info, message: "Sent Friendship State Change Request")
    }
    
    /// Updates the delivery state of a message.
    ///
    /// This method updates the delivery state of a given `EncryptedMessage` and optionally allows for external updates.
    /// It retrieves the current properties of the message, updates the delivery state, and saves the updated message
    /// to the cache. If allowed, it also notifies the session delegate of the delivery state change.
    ///
    /// - Parameters:
    ///   - message: The `EncryptedMessage` whose delivery state is being updated.
    ///   - deliveryState: The new delivery state to be set for the message.
    ///   - messageRecipient: The recipient of the message.
    ///   - allowExternalUpdate: A boolean indicating whether external updates are allowed (default is `false`).
    ///   - sessionDelegate: The `PQSHostDelegate` for managing session-related tasks.
    ///   - cache: The `PQSPersistenceHost` used for caching messages.
    ///   - receiver: The `MessageStoreObserver` that will handle events related to message updates.
    ///   - symmetricKey: The symmetric key used for encryption and decryption of sensitive data.
    ///
    /// - Throws:
    ///   - `PQSError.propsError` if there is an issue retrieving the message properties.
    func updateMessageDeliveryState(
        _ message: EncryptedMessage,
        deliveryState: DeliveryState,
        messageRecipient: MessageRecipient,
        allowExternalUpdate: Bool = false,
        sessionDelegate: PQSHostDelegate,
        cache: PQSPersistenceHost,
        receiver: MessageStoreObserver,
        symmetricKey: SymmetricKey
    ) async throws {
        guard var props = await message.props(symmetricKey: symmetricKey) else { throw PQSError.propsError }
        guard props.deliveryState != deliveryState else {
            // Already in target state; skip update and avoid sending duplicate receipt.
            return
        }
        if allowExternalUpdate {
            // The host call is a durable handoff, not proof of peer delivery.
            // Queue it before committing the local transition so a handoff
            // failure leaves this operation retryable.
            let metadata = DeliveryStateMetadata(
                state: deliveryState,
                sharedId: message.sharedId
            )
            let encodedDeliveryState = try BinaryEncoder().encode(metadata)
            try await sessionDelegate.deliveryStateChanged(
                recipient: messageRecipient,
                metadata: encodedDeliveryState
            )
        }
        props.deliveryState = deliveryState
        let updatedMessage = try await message.updateMessage(with: props, symmetricKey: symmetricKey)
        try await cache.updateMessage(updatedMessage, symmetricKey: symmetricKey)
        await receiver.updatedMessage(updatedMessage)
    }
    
    /// Sends a contact created acknowledgment to the specified recipient.
    ///
    /// This method sends an acknowledgment to the specified contact indicating that a new contact has been created.
    ///
    /// - Parameters:
    ///   - secretName: The secret name of the recipient contact.
    ///   - sessionDelegate: The `PQSHostDelegate` for managing session-related tasks.
    ///   - logger: The logger for logging events and debugging information.
    ///
    /// - Throws: Any error that may occur during the process of sending the acknowledgment.
    func sendContactCreatedAcknowledgment(
        recipient secretName: String,
        sessionDelegate: PQSHostDelegate,
        logger: NeedleTailLogger
    ) async throws {
        logger.log(level: .debug, message: "Sending Contact Created Acknowledgment")
        try await sessionDelegate.createdContact(recipient: .nickname(secretName))
        logger.log(level: .debug, message: "Sent Contact Created Acknowledgment")
    }
    
    /// Requests metadata from a specified contact.
    ///
    /// This method sends a request for metadata to the specified contact.
    ///
    /// - Parameters:
    ///   - secretName: The secret name of the contact from whom to request metadata.
    ///   - sessionDelegate: The `PQSHostDelegate` for managing session-related tasks.
    ///   - logger: The logger for logging events and debugging information.
    ///
    /// - Throws: Any error that may occur during the process of requesting metadata.
    func requestMetadata(
        from secretName: String,
        sessionDelegate: PQSHostDelegate,
        logger: NeedleTailLogger
    ) async throws {
        logger.log(level: .debug, message: "Requesting metadata from \(secretName)")
        try await sessionDelegate.requestMetadata(recipient: .nickname(secretName))
        logger.log(level: .debug, message: "Requested metadata from \(secretName)")
    }
    
    /// Requests the current user's metadata.
    ///
    /// This method sends a request for the current user's metadata.
    ///
    /// - Parameters:
    ///   - sessionDelegate: The `PQSHostDelegate` for managing session-related tasks.
    ///   - logger: The logger for logging events and debugging information.
    ///
    /// - Throws: Any error that may occur during the process of requesting metadata.
    func requestMyMetadata(
        sessionDelegate: PQSHostDelegate,
        logger: NeedleTailLogger
    ) async throws {
        logger.log(level: .debug, message: "Requesting my metadata")
        try await sessionDelegate.requestMetadata(recipient: .personalMessage)
        logger.log(level: .debug, message: "Requested my metadata")
    }
    
    /// Edits the current message with new text.
    ///
    /// This method updates the text of the specified `EncryptedMessage` and notifies the session delegate of the edit.
    ///
    /// - Parameters:
    ///   - message: The `EncryptedMessage` to be edited.
    ///   - newText: The new text to set for the message.
    ///   - sessionDelegate: The `PQSHostDelegate` for managing session-related tasks.
    ///   - cache: The `PQSPersistenceHost` used for caching messages.
    ///   - receiver: The `MessageStoreObserver` that will handle events related to message updates.
    ///   - symmetricKey: The symmetric key used for encryption and decryption of sensitive data.
    ///   - logger: The logger for logging events and debugging information.
    ///
    /// - Throws:
    ///   - Any error that may occur during the process, such as issues with updating the message properties or notifying the session delegate.
    func editCurrentMessage(
        _ message: EncryptedMessage,
        newText: String,
        sessionDelegate: PQSHostDelegate,
        cache: PQSPersistenceHost,
        receiver: MessageStoreObserver,
        symmetricKey: SymmetricKey,
        logger _: NeedleTailLogger
    ) async throws {
        guard var props = await message.props(symmetricKey: symmetricKey) else { return }
        
        props.message.text = newText
        _ = try await message.updateProps(symmetricKey: symmetricKey, props: props)
        let updatedMessage = try await message.updateMessage(with: props, symmetricKey: symmetricKey)
        
        try await cache.updateMessage(updatedMessage, symmetricKey: symmetricKey)
        await receiver.updatedMessage(updatedMessage)
        
        let editMetadata = EditMessageMetadata(value: newText, sharedId: message.sharedId, sender: "")
        let metadata = try BinaryEncoder().encode(editMetadata)
        try await sessionDelegate.editMessage(recipient: props.message.recipient, metadata: metadata)
    }
    
    /// Finds a communication model for a specified message recipient.
    ///
    /// This method retrieves the communication model associated with the given message recipient from the cache.
    ///
    /// - Parameters:
    ///   - messageRecipient: The recipient of the message for which to find the communication model.
    ///   - cache: The `PQSPersistenceHost` used for caching communication models.
    ///   - symmetricKey: The symmetric key used for encryption and decryption of sensitive data.
    ///
    /// - Returns: A `BaseCommunication` instance associated with the specified message recipient.
    /// - Throws:
    ///   - Any error that may occur during the process, such as issues with fetching the communication model.
    func conversation(
        for messageRecipient: MessageRecipient,
        cache: PQSPersistenceHost,
        symmetricKey: SymmetricKey
    ) async throws -> BaseCommunication {
        try await conversation(
            cache: cache,
            communicationType: messageRecipient,
            symmetricKey: symmetricKey
        )
    }
    
    /// Finds a communication model of a specific type from the cache.
    ///
    /// This method retrieves the communication model associated with the specified communication type from the cache.
    ///
    /// - Parameters:
    ///   - cache: The `PQSPersistenceHost` used for caching communication models.
    ///   - communicationType: The type of communication to find (e.g., nickname).
    ///   - symmetricKey: The symmetric key used for encryption and decryption of sensitive data.
    ///
    /// - Returns: A `BaseCommunication` instance associated with the specified communication type.
    /// - Throws:
    ///   - `PQSError.cannotFindCommunication` if no communication model of the specified type is found.
    func conversation(
        cache: PQSPersistenceHost,
        communicationType: MessageRecipient,
        symmetricKey: SymmetricKey
    ) async throws -> BaseCommunication {
        let communications = try await cache.fetchCommunications()
        guard let foundCommunication = await communications.asyncFirst(where: { model in
            do {
                let decrypted = try await model.makeDecryptedModel(of: Communication.self, symmetricKey: symmetricKey)
                return decrypted.communicationType == communicationType
            } catch {
                return false
            }
        }) else {
            throw PQSError.cannotFindCommunication
        }
        
        return foundCommunication
    }
    
    /// Creates a new communication model.
    ///
    /// This method initializes a new `BaseCommunication` instance with the specified recipients, communication type,
    /// and metadata.
    ///
    /// - Parameters:
    ///   - recipients: A set of secret names representing the members of the communication.
    ///   - communicationType: The type of communication (e.g., nickname).
    ///   - metadata: Additional metadata associated with the communication.
    ///   - symmetricKey: The symmetric key used for encryption and decryption of sensitive data.
    ///
    /// - Returns: A newly created `BaseCommunication` instance.
    /// - Throws: Any error that may occur during the creation of the communication model.
    func createCommunicationModel(
        recipients: Set<String>,
        communicationType: MessageRecipient,
        metadata: Data = .init(),
        symmetricKey: SymmetricKey
    ) async throws -> BaseCommunication {
        try BaseCommunication(
            id: UUID(),
            props: .init(
                messageCount: 0,
                members: recipients,
                metadata: metadata,
                blockedMembers: [],
                communicationType: communicationType
            ),
            symmetricKey: symmetricKey
        )
    }
}
