// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";

/**
 * @title ReleaseRegistry
 * @notice Tamper-evident on-chain registry for verified smart contract releases.
 * @dev Non-custodial: explicitly rejects all native token transfers and stores only
 *      cryptographic manifest hashes, public contract addresses, and release versions.
 */
contract ReleaseRegistry is AccessControl, Pausable {
    bytes32 public constant REGISTRAR_ROLE = keccak256("REGISTRAR_ROLE");

    struct ProjectConfig {
        address projectOwner;
        bool exists;
        uint64 createdAt;
    }

    struct ReleaseRecord {
        bytes32 projectId;
        bytes32 contractId;
        string version;
        bytes32 manifestHash;
        bytes32 bytecodeHash;
        bytes32 storageLayoutHash;
        address contractAddress;
        address implementationAddress;
        uint256 chainId;
        address registeredBy;
        uint64 releasedAt;
        bool revoked;
        string revocationReason;
    }

    /// @dev projectId => ProjectConfig
    mapping(bytes32 => ProjectConfig) private _projects;

    /// @dev projectId => signer => authorized
    mapping(bytes32 => mapping(address => bool)) private _projectSigners;

    /// @dev releaseKey (keccak256(projectId, contractId, version)) => ReleaseRecord
    mapping(bytes32 => ReleaseRecord) private _releases;

    /// @dev keccak256(projectId, contractId) => ordered list of releaseKeys
    mapping(bytes32 => bytes32[]) private _contractVersionHistory;

    error FundsNotAccepted();
    error InvalidIdentifier();
    error InvalidAddress();
    error InvalidVersion();
    error ProjectAlreadyExists(bytes32 projectId);
    error ProjectNotFound(bytes32 projectId);
    error UnauthorizedSigner(bytes32 projectId, address caller);
    error ReleaseAlreadyExists(bytes32 projectId, bytes32 contractId, string version);
    error ReleaseNotFound(bytes32 releaseKey);
    error ReleaseAlreadyRevoked(bytes32 releaseKey);

    event ProjectRegistered(
        bytes32 indexed projectId,
        address indexed projectOwner,
        uint64 createdAt
    );

    event ProjectSignerUpdated(
        bytes32 indexed projectId,
        address indexed signer,
        bool authorized,
        address indexed updatedBy
    );

    event ProjectOwnershipTransferred(
        bytes32 indexed projectId,
        address indexed previousOwner,
        address indexed newOwner,
        address transferredBy
    );

    event ReleaseRegistered(
        bytes32 indexed releaseKey,
        bytes32 indexed projectId,
        bytes32 indexed contractId,
        string version,
        bytes32 manifestHash,
        bytes32 bytecodeHash,
        bytes32 storageLayoutHash,
        address contractAddress,
        address implementationAddress,
        uint256 chainId,
        address registeredBy,
        uint64 releasedAt
    );

    event ReleaseRevoked(
        bytes32 indexed releaseKey,
        bytes32 indexed projectId,
        bytes32 indexed contractId,
        string reason,
        address revokedBy,
        uint64 revokedAt
    );

    constructor(address initialAdmin) {
        if (initialAdmin == address(0)) revert InvalidAddress();
        _grantRole(DEFAULT_ADMIN_ROLE, initialAdmin);
        _grantRole(REGISTRAR_ROLE, initialAdmin);
    }

    /// @notice Explicitly reject any ETH transfers. Registry never custodies funds.
    receive() external payable {
        revert FundsNotAccepted();
    }

    fallback() external payable {
        revert FundsNotAccepted();
    }

    function computeReleaseKey(
        bytes32 projectId,
        bytes32 contractId,
        string memory version
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(projectId, contractId, keccak256(bytes(version))));
    }

    function computeContractScopeKey(
        bytes32 projectId,
        bytes32 contractId
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(projectId, contractId));
    }

    function pause() external onlyRole(DEFAULT_ADMIN_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) {
        _unpause();
    }

    /**
     * @notice Register a ChainRelease project and its initial authorized owner signer.
     */
    function registerProject(
        bytes32 projectId,
        address projectOwner
    ) external whenNotPaused {
        if (projectId == bytes32(0)) revert InvalidIdentifier();
        if (projectOwner == address(0)) revert InvalidAddress();
        if (!hasRole(DEFAULT_ADMIN_ROLE, msg.sender) && !hasRole(REGISTRAR_ROLE, msg.sender)) {
            revert UnauthorizedSigner(projectId, msg.sender);
        }
        if (_projects[projectId].exists) revert ProjectAlreadyExists(projectId);

        uint64 ts = uint64(block.timestamp);
        _projects[projectId] = ProjectConfig({
            projectOwner: projectOwner,
            exists: true,
            createdAt: ts
        });
        _projectSigners[projectId][projectOwner] = true;

        emit ProjectRegistered(projectId, projectOwner, ts);
        emit ProjectSignerUpdated(projectId, projectOwner, true, msg.sender);
    }

    /**
     * @notice Authorize or revoke a release signer for a given project.
     */
    function setProjectSigner(
        bytes32 projectId,
        address signer,
        bool authorized
    ) external whenNotPaused {
        if (projectId == bytes32(0)) revert InvalidIdentifier();
        if (signer == address(0)) revert InvalidAddress();
        ProjectConfig memory proj = _projects[projectId];
        if (!proj.exists) revert ProjectNotFound(projectId);

        if (msg.sender != proj.projectOwner && !hasRole(DEFAULT_ADMIN_ROLE, msg.sender)) {
            revert UnauthorizedSigner(projectId, msg.sender);
        }

        _projectSigners[projectId][signer] = authorized;
        emit ProjectSignerUpdated(projectId, signer, authorized, msg.sender);
    }

    /**
     * @notice Transfer project ownership and rotate signer authorization atomically.
     */
    function transferProjectOwnership(
        bytes32 projectId,
        address newOwner
    ) external whenNotPaused {
        if (projectId == bytes32(0)) revert InvalidIdentifier();
        if (newOwner == address(0)) revert InvalidAddress();
        ProjectConfig storage proj = _projects[projectId];
        if (!proj.exists) revert ProjectNotFound(projectId);

        if (msg.sender != proj.projectOwner && !hasRole(DEFAULT_ADMIN_ROLE, msg.sender)) {
            revert UnauthorizedSigner(projectId, msg.sender);
        }

        address previousOwner = proj.projectOwner;
        if (newOwner == previousOwner) revert InvalidAddress();

        proj.projectOwner = newOwner;
        _projectSigners[projectId][previousOwner] = false;
        _projectSigners[projectId][newOwner] = true;

        emit ProjectSignerUpdated(projectId, previousOwner, false, msg.sender);
        emit ProjectSignerUpdated(projectId, newOwner, true, msg.sender);
        emit ProjectOwnershipTransferred(projectId, previousOwner, newOwner, msg.sender);
    }

    /**
     * @notice Record a tamper-evident release attestation on-chain.
     */
    function registerRelease(
        bytes32 projectId,
        bytes32 contractId,
        string calldata version,
        bytes32 manifestHash,
        bytes32 bytecodeHash,
        bytes32 storageLayoutHash,
        address contractAddress,
        address implementationAddress,
        uint256 chainId
    ) external whenNotPaused returns (bytes32 releaseKey) {
        if (projectId == bytes32(0) || contractId == bytes32(0)) revert InvalidIdentifier();
        if (manifestHash == bytes32(0) || bytecodeHash == bytes32(0)) revert InvalidIdentifier();
        if (contractAddress == address(0)) revert InvalidAddress();
        if (bytes(version).length == 0 || bytes(version).length > 64) revert InvalidVersion();
        if (chainId == 0) revert InvalidIdentifier();

        ProjectConfig memory proj = _projects[projectId];
        if (!proj.exists) revert ProjectNotFound(projectId);

        if (
            !_projectSigners[projectId][msg.sender] &&
            !hasRole(DEFAULT_ADMIN_ROLE, msg.sender)
        ) {
            revert UnauthorizedSigner(projectId, msg.sender);
        }

        releaseKey = computeReleaseKey(projectId, contractId, version);
        if (_releases[releaseKey].releasedAt != 0) {
            revert ReleaseAlreadyExists(projectId, contractId, version);
        }

        uint64 ts = uint64(block.timestamp);
        _releases[releaseKey] = ReleaseRecord({
            projectId: projectId,
            contractId: contractId,
            version: version,
            manifestHash: manifestHash,
            bytecodeHash: bytecodeHash,
            storageLayoutHash: storageLayoutHash,
            contractAddress: contractAddress,
            implementationAddress: implementationAddress,
            chainId: chainId,
            registeredBy: msg.sender,
            releasedAt: ts,
            revoked: false,
            revocationReason: ""
        });

        bytes32 scopeKey = computeContractScopeKey(projectId, contractId);
        _contractVersionHistory[scopeKey].push(releaseKey);

        emit ReleaseRegistered(
            releaseKey,
            projectId,
            contractId,
            version,
            manifestHash,
            bytecodeHash,
            storageLayoutHash,
            contractAddress,
            implementationAddress,
            chainId,
            msg.sender,
            ts
        );
    }

    /**
     * @notice Mark a previously registered release as revoked without erasing history.
     */
    function revokeRelease(
        bytes32 releaseKey,
        string calldata reason
    ) external whenNotPaused {
        ReleaseRecord storage rec = _releases[releaseKey];
        if (rec.releasedAt == 0) revert ReleaseNotFound(releaseKey);
        if (rec.revoked) revert ReleaseAlreadyRevoked(releaseKey);

        ProjectConfig memory proj = _projects[rec.projectId];
        if (
            msg.sender != proj.projectOwner &&
            !_projectSigners[rec.projectId][msg.sender] &&
            !hasRole(DEFAULT_ADMIN_ROLE, msg.sender)
        ) {
            revert UnauthorizedSigner(rec.projectId, msg.sender);
        }

        rec.revoked = true;
        rec.revocationReason = reason;

        emit ReleaseRevoked(
            releaseKey,
            rec.projectId,
            rec.contractId,
            reason,
            msg.sender,
            uint64(block.timestamp)
        );
    }

    function isProjectRegistered(bytes32 projectId) external view returns (bool) {
        return _projects[projectId].exists;
    }

    function getProject(bytes32 projectId) external view returns (ProjectConfig memory) {
        return _projects[projectId];
    }

    function isAuthorizedSigner(bytes32 projectId, address signer) external view returns (bool) {
        return _projectSigners[projectId][signer];
    }

    function getRelease(bytes32 releaseKey) external view returns (ReleaseRecord memory) {
        return _releases[releaseKey];
    }

    function getContractVersionHistory(
        bytes32 projectId,
        bytes32 contractId
    ) external view returns (bytes32[] memory) {
        return _contractVersionHistory[computeContractScopeKey(projectId, contractId)];
    }

    function getContractVersionCount(
        bytes32 projectId,
        bytes32 contractId
    ) external view returns (uint256) {
        return _contractVersionHistory[computeContractScopeKey(projectId, contractId)].length;
    }

    function getContractVersionHistoryPaginated(
        bytes32 projectId,
        bytes32 contractId,
        uint256 offset,
        uint256 limit
    ) external view returns (bytes32[] memory page, uint256 total) {
        bytes32[] storage history = _contractVersionHistory[computeContractScopeKey(projectId, contractId)];
        total = history.length;
        if (offset >= total || limit == 0) {
            return (new bytes32[](0), total);
        }
        uint256 end = offset + limit;
        if (end > total) {
            end = total;
        }
        uint256 size = end - offset;
        page = new bytes32[](size);
        for (uint256 i = 0; i < size; i++) {
            page[i] = history[offset + i];
        }
    }

    function getLatestRelease(
        bytes32 projectId,
        bytes32 contractId
    ) external view returns (ReleaseRecord memory) {
        bytes32[] memory history = _contractVersionHistory[computeContractScopeKey(projectId, contractId)];
        if (history.length == 0) revert ReleaseNotFound(bytes32(0));
        return _releases[history[history.length - 1]];
    }

    function verifyReleaseManifest(
        bytes32 projectId,
        bytes32 contractId,
        string calldata version,
        bytes32 expectedManifestHash
    ) external view returns (bool valid, bool revoked, bytes32 releaseKey) {
        releaseKey = computeReleaseKey(projectId, contractId, version);
        ReleaseRecord memory rec = _releases[releaseKey];
        if (rec.releasedAt == 0) {
            return (false, false, releaseKey);
        }
        return (rec.manifestHash == expectedManifestHash && !rec.revoked, rec.revoked, releaseKey);
    }
}
