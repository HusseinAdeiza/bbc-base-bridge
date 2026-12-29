// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {WrappedBBC} from "../src/WrappedBBC.sol";

contract BridgeHandler is Test {
    WrappedBBC public immutable token;
    uint256 internal immutable pk1;
    uint256 internal immutable pk2;
    uint256 internal immutable pk3;
    address internal immutable admin;
    address internal immutable guardian;

    // Cross-chain ghost ledger simulating the BBC vault.
    uint256 public ghostLockedOnBBC;
    uint256 public ghostReleasedOnBBC;
    uint64 public ghostLockSeq;

    address[] public actors;
    bytes32[] public claimedIds;

    constructor(
        WrappedBBC _token,
        uint256 _pk1,
        uint256 _pk2,
        uint256 _pk3,
        address _admin,
        address _guardian
    ) {
        token = _token;
        pk1 = _pk1;
        pk2 = _pk2;
        pk3 = _pk3;
        admin = _admin;
        guardian = _guardian;
        actors.push(address(0xA001));
        actors.push(address(0xA002));
        actors.push(address(0xA003));
        actors.push(address(0xA004));
    }

    function actorCount() external view returns (uint256) {
        return actors.length;
    }

    function claimedIdCount() external view returns (uint256) {
        return claimedIds.length;
    }

    function _signPairSorted(uint256 pkA, uint256 pkB, bytes32 digest) internal pure returns (bytes[] memory sigs) {
        (uint8 vA, bytes32 rA, bytes32 sA) = vm.sign(pkA, digest);
        (uint8 vB, bytes32 rB, bytes32 sB) = vm.sign(pkB, digest);
        sigs = new bytes[](2);
        if (vm.addr(pkA) < vm.addr(pkB)) {
            sigs[0] = abi.encodePacked(rA, sA, vA);
            sigs[1] = abi.encodePacked(rB, sB, vB);
        } else {
            sigs[0] = abi.encodePacked(rB, sB, vB);
            sigs[1] = abi.encodePacked(rA, sA, vA);
        }
    }

    /// @notice Simulates a finalized BBC VaultLocked event followed by an EVM claim.
    function lockAndClaim(uint256 actorSeed, uint256 amount, uint256 pairSeed) external {
        if (token.paused()) return;
        amount = bound(amount, 1, token.MAX_CLAIM());

        uint256 day = vm.getBlockTimestamp() / 1 days;
        if (token.mintedOnDay(day) + amount > token.DAILY_MINT_LIMIT()) return;

        address to = actors[actorSeed % actors.length];
        uint64 lockNonce = ghostLockSeq++;
        bytes32 txId = keccak256(abi.encode("bbc-lock", lockNonce));
        uint32 eventIdx = 0;

        // Honest-majority operators only sign after BBC lock is finalized.
        ghostLockedOnBBC += amount;

        bytes32 digest = token.claimDigest(txId, eventIdx, lockNonce, to, amount);
        uint256 pick = pairSeed % 3;
        bytes[] memory sigs = pick == 0
            ? _signPairSorted(pk1, pk2, digest)
            : (pick == 1 ? _signPairSorted(pk1, pk3, digest) : _signPairSorted(pk2, pk3, digest));

        token.claim(txId, eventIdx, lockNonce, to, amount, sigs);
        claimedIds.push(token.computeClaimId(txId, eventIdx));
    }

    /// @notice Simulates a user burning wBBC to redeem BBC on the vault.
    function burnAndRelease(uint256 actorSeed, uint256 amount, uint256 bbcToSeed) external {
        if (token.paused()) return;
        address from = actors[actorSeed % actors.length];
        uint256 bal = token.balanceOf(from);
        if (bal == 0) return;

        uint256 maxBurn = bal < token.MAX_BURN() ? bal : token.MAX_BURN();
        amount = bound(amount, 1, maxBurn);
        bytes32 bbcTo = keccak256(abi.encode("bbc-addr", bbcToSeed));
        if (bbcTo == bytes32(0) || bbcTo == token.bbcVault()) bbcTo = bytes32(uint256(0xCAFE));

        vm.prank(from);
        token.burnToBBC(bbcTo, amount);

        // Vault releases at most what was burned.
        ghostReleasedOnBBC += amount;
    }

    /// @notice Simulates ERC-20 transfers between actors.
    function transferBetweenActors(uint256 fromSeed, uint256 toSeed, uint256 amount) external {
        address from = actors[fromSeed % actors.length];
        address to = actors[toSeed % actors.length];
        uint256 bal = token.balanceOf(from);
        if (bal == 0) return;
        amount = bound(amount, 1, bal);
        vm.prank(from);
        bool ok = token.transfer(to, amount);
        assertTrue(ok);
    }

    /// @notice Advances time across UTC days.
    function warpTime(uint256 delta) external {
        delta = bound(delta, 1, 2 days);
        vm.warp(vm.getBlockTimestamp() + delta);
    }

    /// @notice Exercises pause / unpause governance.
    function togglePause() external {
        if (token.paused()) {
            vm.prank(admin);
            token.unpause();
        } else {
            vm.prank(guardian);
            token.pause();
        }
    }
}

contract WrappedBBCInvariantTest is StdInvariant, Test {
    uint32 internal constant BBC_MAINNET_CHAIN_ID = 3_149_922_305;
    bytes32 internal constant VAULT = bytes32(uint256(0xBEEF));

    uint256 internal constant PK1 = 0x3001;
    uint256 internal constant PK2 = 0x3002;
    uint256 internal constant PK3 = 0x3003;

    WrappedBBC internal token;
    BridgeHandler internal handler;

    function setUp() public {
        vm.chainId(84532);
        address[] memory ops = new address[](3);
        ops[0] = vm.addr(PK1);
        ops[1] = vm.addr(PK2);
        ops[2] = vm.addr(PK3);

        address admin = address(0xAD01);
        address guardian = address(0x6A01);

        token = new WrappedBBC(
            "Wrapped BBC (Base Sepolia)",
            "wBBC",
            BBC_MAINNET_CHAIN_ID,
            VAULT,
            ops,
            2,
            admin,
            guardian
        );

        handler = new BridgeHandler(token, PK1, PK2, PK3, admin, guardian);
        targetContract(address(handler));
    }

    /// @notice Core supply conservation: totalSupply == totalMinted - totalBurned.
    function invariant_supplyEqualsMintedMinusBurned() public view {
        assertEq(token.totalSupply(), token.totalMinted() - token.totalBurned());
    }

    /// @notice Cross-chain backing invariant: minted <= locked and totalSupply <= vault balance.
    function invariant_mintedNeverExceedsLocked() public view {
        assertLe(token.totalMinted(), handler.ghostLockedOnBBC());
        assertLe(token.totalSupply(), handler.ghostLockedOnBBC() - handler.ghostReleasedOnBBC());
    }

    /// @notice Sum of all actor balances equals totalSupply.
    function invariant_sumOfBalancesEqualsTotalSupply() public view {
        uint256 sum;
        uint256 n = handler.actorCount();
        for (uint256 i; i < n; i++) {
            sum += token.balanceOf(handler.actors(i));
        }
        assertEq(sum, token.totalSupply());
    }

    /// @notice Daily mint cap is never exceeded for the current day.
    function invariant_dailyMintCapRespected() public view {
        uint256 day = vm.getBlockTimestamp() / 1 days;
        assertLe(token.mintedOnDay(day), token.DAILY_MINT_LIMIT());
    }

    /// @notice Operator threshold invariant always holds.
    function invariant_operatorThresholdValid() public view {
        assertGe(token.threshold(), 2);
        assertLe(token.threshold(), token.operatorCount());
        assertLe(token.operatorCount(), token.MAX_OPERATORS());
    }

    /// @notice Every recorded claimId remains permanently marked claimed.
    function invariant_claimedIdsMonotonic() public view {
        uint256 n = handler.claimedIdCount();
        for (uint256 i; i < n; i++) {
            assertTrue(token.claimed(handler.claimedIds(i)));
        }
    }
}
