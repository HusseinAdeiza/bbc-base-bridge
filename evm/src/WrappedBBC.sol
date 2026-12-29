// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";

/// @title WrappedBBC
/// @notice Wrapped Blazar Bot Chain (BBC) ERC-20 on Base (mainnet 8453 / Sepolia 84532).
/// @dev Beta · AI security-reviewed, not yet independently audited.
///
/// Trust model:
/// - Trusted M-of-N (2-of-3) lock-and-mint bridge. Any `threshold` distinct active operators
///   can co-sign an EIP-712 claim to mint wBBC within per-claim and daily caps.
/// - `PAUSER_ROLE` (held by an emergency guardian and admin) can only pause mints and burns.
/// - `DEFAULT_ADMIN_ROLE` (intended to be an OpenZeppelin TimelockController owned by a Safe
///   multisig) can unpause, rotate/add/remove operators, and update `threshold`.
/// - Non-upgradeable. Rotated/removed operator keys are permanently revoked (A -> B -> A blocked).
///
/// Invariants:
/// - `decimals() == 18` (matches native BBC).
/// - `totalSupply() == totalMinted - totalBurned`.
/// - Under honest-majority operators, `totalMinted <= cumulativeLockedOnBBC` and
///   `totalSupply() <= vaultLockedBBC`.
/// - Each `(bbcTxId, bbcEventIndex)` pair can be claimed at most once.
/// - `threshold >= 2` and `threshold <= operatorCount <= MAX_OPERATORS`.
contract WrappedBBC is ERC20, EIP712, Pausable, ReentrancyGuard, AccessControl {
    /// @notice Role allowed to trigger emergency pause (cannot unpause or change operators).
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    /// @notice EIP-712 struct typehash for mint claims.
    bytes32 public constant CLAIM_TYPEHASH = keccak256(
        "Claim(uint32 bbcChainId,bytes32 bbcVault,bytes32 bbcTxId,uint32 bbcEventIndex,uint64 lockNonce,address to,uint256 amount)"
    );

    /// @notice Maximum operators allowed (bounds signature-verification loop gas).
    uint256 public constant MAX_OPERATORS = 15;

    /// @notice Per-claim mint cap; matches the BBC vault's MAX_LOCK (100 BBC).
    uint256 public constant MAX_CLAIM = 100 ether;

    /// @notice Per-burn redeem cap; matches the BBC vault's MAX_RELEASE (100 BBC).
    uint256 public constant MAX_BURN = 100 ether;

    /// @notice Daily mint cap (UTC day bucket); matches the BBC vault's DAILY_RELEASE_LIMIT (1,000 BBC).
    /// @dev Discrete 24h UTC day bucket: up to 2x DAILY_MINT_LIMIT is possible across a midnight boundary.
    uint256 public constant DAILY_MINT_LIMIT = 1_000 ether;

    /// @notice BBC chain id bound into every claim digest (0xBBC00001 = 3149922305 on mainnet).
    uint32 public immutable bbcChainId;

    /// @notice 32-byte BBC vault contract address bound into every claim digest and burn id.
    bytes32 public immutable bbcVault;

    /// @notice Minimum distinct operator signatures required per claim (always >= 2).
    uint256 public threshold;

    /// @notice Current number of active operators.
    uint256 public operatorCount;

    /// @notice Active operator allowlist.
    mapping(address => bool) public isOperator;

    /// @notice Permanently revoked operator keys (cannot be re-added after removal/rotation).
    mapping(address => bool) public revokedOperator;

    /// @notice Replay protection keyed on `keccak256(abi.encode(bbcTxId, bbcEventIndex))`.
    mapping(bytes32 => bool) public claimed;

    /// @notice Cumulative amount minted on each UTC day (`block.timestamp / 1 days`).
    mapping(uint256 => uint256) public mintedOnDay;

    /// @notice Monotonic counter for burn-to-BBC events.
    uint256 public burnNonce;

    /// @notice Cumulative wBBC minted via `claim`.
    uint256 public totalMinted;

    /// @notice Cumulative wBBC burned via `burnToBBC`.
    uint256 public totalBurned;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    event Claimed(
        bytes32 indexed claimId,
        bytes32 indexed bbcTxId,
        uint32 bbcEventIndex,
        uint64 lockNonce,
        address indexed to,
        uint256 amount
    );

    event Burned(
        uint256 indexed burnNonce,
        bytes32 indexed burnId,
        address indexed from,
        bytes32 bbcTo,
        uint256 amount
    );

    event OperatorAdded(address indexed operator);
    event OperatorRemoved(address indexed operator);
    event ThresholdUpdated(uint256 oldThreshold, uint256 newThreshold);

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------

    error ZeroAddress();
    error ZeroBbcChainId();
    error ZeroBbcVault();
    error ZeroTxId();
    error InvalidRecipient();
    error InvalidAmount();
    error InvalidThreshold();
    error TooManyOperators();
    error OperatorAlreadyActive(address operator);
    error OperatorNotActive(address operator);
    error OperatorPermanentlyRevoked(address operator);
    error AlreadyClaimed(bytes32 claimId);
    error DailyMintLimitExceeded();
    error InvalidSignatureCount();
    error UnorderedOrDuplicateSigner(address signer);
    error InvalidSigner(address signer);
    error DefaultAdminRenounceDisabled();

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    /// @param name_ ERC-20 token name (e.g. "Wrapped BBC").
    /// @param symbol_ ERC-20 token symbol (e.g. "wBBC").
    /// @param bbcChainId_ BBC network chain id (3149922305 for mainnet).
    /// @param bbcVault_ 32-byte BBC vault address.
    /// @param initialOperators Distinct non-zero initial operator addresses.
    /// @param initialThreshold Required signature count (>= 2 and <= initialOperators.length).
    /// @param admin_ Address granted DEFAULT_ADMIN_ROLE and PAUSER_ROLE (Safe + TimelockController in prod).
    /// @param guardian_ Address granted PAUSER_ROLE only (emergency pause).
    constructor(
        string memory name_,
        string memory symbol_,
        uint32 bbcChainId_,
        bytes32 bbcVault_,
        address[] memory initialOperators,
        uint256 initialThreshold,
        address admin_,
        address guardian_
    ) ERC20(name_, symbol_) EIP712("WrappedBBC", "1") {
        if (bbcChainId_ == 0) revert ZeroBbcChainId();
        if (bbcVault_ == bytes32(0)) revert ZeroBbcVault();
        if (admin_ == address(0) || guardian_ == address(0)) revert ZeroAddress();
        if (initialOperators.length > MAX_OPERATORS) revert TooManyOperators();
        if (initialThreshold < 2 || initialThreshold > initialOperators.length) revert InvalidThreshold();

        bbcChainId = bbcChainId_;
        bbcVault = bbcVault_;
        threshold = initialThreshold;

        // forge-lint: disable-start(require-revert-in-loop)
        for (uint256 i; i < initialOperators.length; i++) {
            address op = initialOperators[i];
            if (op == address(0)) revert ZeroAddress();
            if (isOperator[op]) revert OperatorAlreadyActive(op);
            isOperator[op] = true;
            emit OperatorAdded(op);
        }
        // forge-lint: disable-end(require-revert-in-loop)
        operatorCount = initialOperators.length;

        _grantRole(DEFAULT_ADMIN_ROLE, admin_);
        _grantRole(PAUSER_ROLE, admin_);
        _grantRole(PAUSER_ROLE, guardian_);
    }

    // -------------------------------------------------------------------------
    // Views & Digest Helpers
    // -------------------------------------------------------------------------

    /// @notice Computes the replay-protection key for a BBC lock event.
    function computeClaimId(bytes32 bbcTxId, uint32 bbcEventIndex) public pure returns (bytes32) {
        return keccak256(abi.encode(bbcTxId, bbcEventIndex));
    }

    /// @notice Returns true if the given BBC lock event has already been claimed.
    function isClaimed(bytes32 bbcTxId, uint32 bbcEventIndex) external view returns (bool) {
        return claimed[computeClaimId(bbcTxId, bbcEventIndex)];
    }

    /// @notice Computes the EIP-712 digest that operators sign for a claim.
    function claimDigest(
        bytes32 bbcTxId,
        uint32 bbcEventIndex,
        uint64 lockNonce,
        address to,
        uint256 amount
    ) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(CLAIM_TYPEHASH, bbcChainId, bbcVault, bbcTxId, bbcEventIndex, lockNonce, to, amount)
        );
        return _hashTypedDataV4(structHash);
    }

    /// @notice Computes the domain-separated 32-byte burn id consumed by the BBC vault's `release`.
    function computeBurnId(uint256 nonce) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), bbcChainId, bbcVault, nonce));
    }

    /// @notice Exposes the current EIP-712 domain separator.
    function domainSeparator() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    // -------------------------------------------------------------------------
    // Bridge Operations
    // -------------------------------------------------------------------------

    /// @notice Mints wBBC to the fixed recipient `to` upon presenting `threshold` distinct operator EIP-712 signatures.
    /// @dev Anyone may submit a valid claim; front-running only pays gas for the fixed recipient `to`.
    ///      Signatures MUST be ordered by strictly ascending signer address to prevent duplicates.
    function claim(
        bytes32 bbcTxId,
        uint32 bbcEventIndex,
        uint64 lockNonce,
        address to,
        uint256 amount,
        bytes[] calldata sigs
    ) external nonReentrant whenNotPaused {
        if (bbcTxId == bytes32(0)) revert ZeroTxId();
        if (to == address(0) || to == address(this)) revert InvalidRecipient();
        if (amount == 0 || amount > MAX_CLAIM) revert InvalidAmount();

        uint256 sigLen = sigs.length;
        if (sigLen != threshold) revert InvalidSignatureCount();

        bytes32 claimId = computeClaimId(bbcTxId, bbcEventIndex);
        if (claimed[claimId]) revert AlreadyClaimed(claimId);

        uint256 day = block.timestamp / 1 days;
        uint256 nextDayTotal = mintedOnDay[day] + amount;
        if (nextDayTotal > DAILY_MINT_LIMIT) revert DailyMintLimitExceeded();

        bytes32 digest = claimDigest(bbcTxId, bbcEventIndex, lockNonce, to, amount);
        address lastSigner = address(0);
        // forge-lint: disable-start(require-revert-in-loop)
        for (uint256 i; i < sigLen; i++) {
            address signer = ECDSA.recover(digest, sigs[i]);
            if (signer <= lastSigner) revert UnorderedOrDuplicateSigner(signer);
            if (!isOperator[signer]) revert InvalidSigner(signer);
            lastSigner = signer;
        }
        // forge-lint: disable-end(require-revert-in-loop)

        // Effects before mint
        claimed[claimId] = true;
        mintedOnDay[day] = nextDayTotal;
        totalMinted += amount;

        emit Claimed(claimId, bbcTxId, bbcEventIndex, lockNonce, to, amount);
        _mint(to, amount);
    }

    /// @notice Burns wBBC from `msg.sender` and emits a `Burned` event for BBC vault release.
    /// @param bbcTo 32-byte recipient address on BBC (must be non-zero and not `bbcVault`).
    /// @param amount Amount of wBBC to burn in 18-decimal base units (0 < amount <= MAX_BURN).
    function burnToBBC(bytes32 bbcTo, uint256 amount) external nonReentrant whenNotPaused {
        if (bbcTo == bytes32(0) || bbcTo == bbcVault) revert InvalidRecipient();
        if (amount == 0 || amount > MAX_BURN) revert InvalidAmount();

        uint256 nonce = burnNonce;
        burnNonce = nonce + 1;
        totalBurned += amount;
        bytes32 burnId = computeBurnId(nonce);

        _burn(msg.sender, amount);
        emit Burned(nonce, burnId, msg.sender, bbcTo, amount);
    }

    // -------------------------------------------------------------------------
    // Pause & Operator Administration
    // -------------------------------------------------------------------------

    /// @notice Pauses `claim` and `burnToBBC`. Callable by `PAUSER_ROLE` (guardian multisig or admin)
    ///         or any active operator (1-of-3 emergency brake; M-6). Unpausing requires `DEFAULT_ADMIN_ROLE`.
    function pause() external {
        if (!hasRole(PAUSER_ROLE, msg.sender) && !isOperator[msg.sender]) {
            revert AccessControlUnauthorizedAccount(msg.sender, PAUSER_ROLE);
        }
        _pause();
    }

    /// @notice Resumes `claim` and `burnToBBC`. Callable only by `DEFAULT_ADMIN_ROLE` (timelocked multisig).
    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) {
        _unpause();
    }

    /// @notice Adds a new operator. Permanently revoked keys cannot be re-added.
    function addOperator(address op) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _addOperator(op);
    }

    /// @notice Removes and permanently revokes an operator while preserving `operatorCount >= threshold`.
    function removeOperator(address op) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (!isOperator[op]) revert OperatorNotActive(op);
        if (operatorCount - 1 < threshold) revert InvalidThreshold();
        // forge-lint: disable-next-line(missing-events-access-control) -- OperatorRemoved/OperatorAdded emitted on the next line
        isOperator[op] = false;
        emit OperatorRemoved(op);
        revokedOperator[op] = true;
        operatorCount -= 1;
    }

    /// @notice Atomically replaces `oldOp` (permanently revoked) with `newOp`.
    function rotateOperator(address oldOp, address newOp) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (!isOperator[oldOp]) revert OperatorNotActive(oldOp);
        if (newOp == address(0)) revert ZeroAddress();
        if (isOperator[newOp]) revert OperatorAlreadyActive(newOp);
        if (revokedOperator[newOp]) revert OperatorPermanentlyRevoked(newOp);

        // forge-lint: disable-next-line(missing-events-access-control) -- OperatorRemoved/OperatorAdded emitted on the next line
        isOperator[oldOp] = false;
        emit OperatorRemoved(oldOp);
        revokedOperator[oldOp] = true;
        isOperator[newOp] = true;
        emit OperatorAdded(newOp);
    }

    /// @notice Updates the required operator signature threshold (`2 <= newThreshold <= operatorCount`).
    function setThreshold(uint256 newThreshold) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (newThreshold < 2 || newThreshold > operatorCount) revert InvalidThreshold();
        uint256 old = threshold;
        threshold = newThreshold;
        emit ThresholdUpdated(old, newThreshold);
    }

    /// @notice Disables renouncing `DEFAULT_ADMIN_ROLE` to prevent accidentally bricking administration.
    function renounceRole(bytes32 role, address callerConfirmation) public override {
        if (role == DEFAULT_ADMIN_ROLE) revert DefaultAdminRenounceDisabled();
        super.renounceRole(role, callerConfirmation);
    }

    function _addOperator(address op) internal {
        if (op == address(0)) revert ZeroAddress();
        if (isOperator[op]) revert OperatorAlreadyActive(op);
        if (revokedOperator[op]) revert OperatorPermanentlyRevoked(op);
        if (operatorCount >= MAX_OPERATORS) revert TooManyOperators();
        // forge-lint: disable-next-line(missing-events-access-control) -- OperatorRemoved/OperatorAdded emitted on the next line
        isOperator[op] = true;
        emit OperatorAdded(op);
        operatorCount += 1;
    }
}
