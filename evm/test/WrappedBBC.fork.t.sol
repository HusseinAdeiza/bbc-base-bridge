// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {TimelockController} from "@openzeppelin/contracts/governance/TimelockController.sol";
import {WrappedBBC} from "../src/WrappedBBC.sol";

/// @notice End-to-end Base Sepolia (84532) lifecycle & TimelockController governance test.
/// Runs standalone in Forge or against a pinned Base Sepolia fork (`--fork-url https://sepolia.base.org`).
contract WrappedBBCForkTest is Test {
    uint32 internal constant BBC_MAINNET_CHAIN_ID = 3_149_922_305;
    bytes32 internal constant VAULT = bytes32(uint256(0xB1A2A4));
    bytes32 internal constant BBC_USER = bytes32(uint256(0xC0FFEE));

    uint256 internal constant PK1 = 0x5001;
    uint256 internal constant PK2 = 0x5002;
    uint256 internal constant PK3 = 0x5003;
    uint256 internal constant PK4 = 0x5004;

    address internal multisig = address(0x5AFE);
    address internal guardian = address(0x6A01);
    address internal user = address(0xBEEF01);
    address internal submitter = address(0xBEEF02);

    TimelockController internal timelock;
    WrappedBBC internal token;

    function setUp() public {
        if (block.chainid != 84532) {
            vm.chainId(84532);
        }

        address[] memory proposers = new address[](1);
        proposers[0] = multisig;
        address[] memory executors = new address[](1);
        executors[0] = multisig;
        timelock = new TimelockController(2 days, proposers, executors, address(0));

        address[] memory ops = new address[](3);
        ops[0] = vm.addr(PK1);
        ops[1] = vm.addr(PK2);
        ops[2] = vm.addr(PK3);

        token = new WrappedBBC(
            "Wrapped BBC (Base Sepolia)",
            "wBBC",
            BBC_MAINNET_CHAIN_ID,
            VAULT,
            ops,
            2,
            address(timelock),
            guardian
        );
    }

    function _signPair(uint256 pkA, uint256 pkB, bytes32 digest) internal pure returns (bytes[] memory sigs) {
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

    function test_e2eClaimBurnEmergencyPauseAndTimelockedRotation() public {
        // 1. Permissionless submitter delivers 2-of-3 EIP-712 claim for user
        bytes32 txId = keccak256("bbc-sepolia-lock-1");
        bytes32 digest = token.claimDigest(txId, 0, 1, user, 42 ether);
        bytes[] memory sigs = _signPair(PK1, PK3, digest);

        vm.prank(submitter);
        token.claim(txId, 0, 1, user, 42 ether, sigs);
        assertEq(token.balanceOf(user), 42 ether);
        assertTrue(token.isClaimed(txId, 0));

        // 2. User burns 12 wBBC back to BBC
        bytes32 expectedBurnId = token.computeBurnId(0);
        vm.expectEmit(true, true, true, true);
        emit WrappedBBC.Burned(0, expectedBurnId, user, BBC_USER, 12 ether);
        vm.prank(user);
        token.burnToBBC(BBC_USER, 12 ether);

        assertEq(token.balanceOf(user), 30 ether);
        assertEq(token.totalSupply(), 30 ether);
        assertEq(token.totalMinted(), 42 ether);
        assertEq(token.totalBurned(), 12 ether);

        // 3. Emergency guardian pauses immediately (no timelock delay)
        vm.prank(guardian);
        token.pause();
        assertTrue(token.paused());

        // 4. Multisig schedules operator rotation + unpause via TimelockController (48h delay)
        bytes memory rotateCall = abi.encodeCall(WrappedBBC.rotateOperator, (vm.addr(PK3), vm.addr(PK4)));
        bytes memory unpauseCall = abi.encodeCall(WrappedBBC.unpause, ());
        bytes32 salt = keccak256("incident-rotation-1");

        vm.startPrank(multisig);
        timelock.schedule(address(token), 0, rotateCall, bytes32(0), salt, 2 days);
        timelock.schedule(address(token), 0, unpauseCall, bytes32(0), salt, 2 days);

        // Cannot execute before delay
        vm.expectRevert();
        timelock.execute(address(token), 0, rotateCall, bytes32(0), salt);

        // Advance 2 days and execute
        vm.warp(vm.getBlockTimestamp() + 2 days);
        timelock.execute(address(token), 0, rotateCall, bytes32(0), salt);
        timelock.execute(address(token), 0, unpauseCall, bytes32(0), salt);
        vm.stopPrank();

        assertFalse(token.paused());
        assertFalse(token.isOperator(vm.addr(PK3)));
        assertTrue(token.revokedOperator(vm.addr(PK3)));
        assertTrue(token.isOperator(vm.addr(PK4)));

        // 5. Claim with new operator set succeeds
        bytes32 txId2 = keccak256("bbc-sepolia-lock-2");
        bytes32 digest2 = token.claimDigest(txId2, 0, 2, user, 10 ether);
        token.claim(txId2, 0, 2, user, 10 ether, _signPair(PK2, PK4, digest2));
        assertEq(token.balanceOf(user), 40 ether);
    }
}
