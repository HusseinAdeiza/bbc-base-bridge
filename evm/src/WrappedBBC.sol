// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

contract WrappedBBC is ERC20 {
    bytes32 public immutable vault;      // BBC vault address
    uint256 public immutable threshold;
    mapping(address => bool) public isOperator;
    mapping(uint64 => bool) public claimed;
    uint256 public burnNonce;
    address public immutable guardian;   // can only pause and unpause
    bool public paused;
    uint256 public constant DAILY_MINT_LIMIT = 1_000 ether; // caps damage from stolen keys
    mapping(uint256 => uint256) public mintedOnDay;
    uint256 public constant MAX_BURN = 100 ether;
    /// Per-claim mint cap; must equal the vault's MAX_LOCK (100 BBC).
    uint256 public constant MAX_CLAIM = 100 ether;

    event Claimed(uint64 indexed lockNonce, address indexed to, uint256 amount);
    event Burned(uint256 indexed burnNonce, address indexed from, bytes32 bbcTo, uint256 amount);

    constructor(bytes32 _vault, address[] memory ops, uint256 _threshold, address _guardian)
        ERC20("Wrapped BBC (test)", "wBBC")
    {
        require(_threshold > 1 && _threshold <= ops.length, "threshold");
        require(_guardian != address(0) && _vault != bytes32(0), "zero");
        for (uint256 i; i < ops.length; i++) {
            require(ops[i] != address(0) && !isOperator[ops[i]], "bad operator");
            isOperator[ops[i]] = true;
        }
        guardian = _guardian;
        vault = _vault;
        threshold = _threshold;
    }

    function setPaused(bool value) external {
        require(msg.sender == guardian, "guardian only");
        paused = value;
    }

    /// Signatures must be ordered by signer address, which rules out duplicates.
    function claim(uint64 lockNonce, address to, uint256 amount, bytes[] calldata sigs) external {
        require(!paused, "paused");
        require(!claimed[lockNonce], "claimed");
        require(amount > 0 && amount <= MAX_CLAIM, "amount");
        require(to != address(0), "recipient");
        require((mintedOnDay[block.timestamp / 1 days] += amount) <= DAILY_MINT_LIMIT, "daily limit");
        require(sigs.length >= threshold, "not enough signatures");
        bytes32 digest = MessageHashUtils.toEthSignedMessageHash(
            keccak256(abi.encode(block.chainid, address(this), vault, lockNonce, to, amount))
        );
        address last;
        for (uint256 i; i < sigs.length; i++) {
            address signer = ECDSA.recover(digest, sigs[i]);
            require(signer > last && isOperator[signer], "bad signer");
            last = signer;
        }
        claimed[lockNonce] = true;
        _mint(to, amount);
        emit Claimed(lockNonce, to, amount);
    }

    function burnToBBC(bytes32 bbcTo, uint256 amount) external {
        require(!paused, "paused");
        require(amount > 0 && amount <= MAX_BURN, "amount"); // must match the vault's cap
        require(bbcTo != bytes32(0), "recipient");
        _burn(msg.sender, amount);
        emit Burned(burnNonce++, msg.sender, bbcTo, amount);
    }
}
