// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {WrappedBBC} from "../src/WrappedBBC.sol";

contract WrappedBBCTest is Test {
    WrappedBBC token;
    bytes32 constant VAULT = keccak256("bbc vault");
    uint256 constant OP1_PK = 0xA11CE;
    uint256 constant OP2_PK = 0xB0B;
    uint256 constant OP3_PK = 0xCA401;
    uint256 constant STRANGER_PK = 0xDEAD;
    address guardian = address(0x6A4D);
    address user = address(0xBEEF);
    address[] ops;

    function setUp() public {
        ops.push(vm.addr(OP1_PK));
        ops.push(vm.addr(OP2_PK));
        ops.push(vm.addr(OP3_PK));
        token = new WrappedBBC(VAULT, ops, 2, guardian);
        vm.chainId(84532); // Base Sepolia
        vm.warp(10 days);
    }

    function digest(uint64 nonce, address to, uint256 amount) internal view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "\x19Ethereum Signed Message:\n32",
                keccak256(abi.encode(block.chainid, address(token), VAULT, nonce, to, amount))
            )
        );
    }

    function sig(uint256 pk, bytes32 d) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, d);
        return abi.encodePacked(r, s, v);
    }

    /// Two signatures sorted by signer address, as claim() requires.
    function sortedPair(uint256 pkA, uint256 pkB, bytes32 d) internal pure returns (bytes[] memory out) {
        out = new bytes[](2);
        if (vm.addr(pkA) < vm.addr(pkB)) {
            out[0] = sig(pkA, d);
            out[1] = sig(pkB, d);
        } else {
            out[0] = sig(pkB, d);
            out[1] = sig(pkA, d);
        }
    }

    function claimAs(uint64 nonce, address to, uint256 amount, bytes[] memory sigs) internal {
        vm.prank(user);
        token.claim(nonce, to, amount, sigs);
    }

    function test_claimWithSortedOperatorSignaturesMints() public {
        bytes32 d = digest(1, user, 5 ether);
        claimAs(1, user, 5 ether, sortedPair(OP1_PK, OP3_PK, d));
        assertEq(token.balanceOf(user), 5 ether);
        assertTrue(token.claimed(1));
    }

    function test_claimRejectsUnsortedSignatures() public {
        bytes32 d = digest(1, user, 1 ether);
        bytes[] memory s = sortedPair(OP1_PK, OP2_PK, d);
        (s[0], s[1]) = (s[1], s[0]);
        vm.expectRevert(bytes("bad signer"));
        claimAs(1, user, 1 ether, s);
    }

    function test_claimRejectsDuplicateSigner() public {
        bytes32 d = digest(1, user, 1 ether);
        bytes[] memory s = new bytes[](2);
        s[0] = sig(OP1_PK, d);
        s[1] = sig(OP1_PK, d);
        vm.expectRevert(bytes("bad signer"));
        claimAs(1, user, 1 ether, s);
    }

    function test_claimRejectsNonOperator() public {
        bytes32 d = digest(1, user, 1 ether);
        vm.expectRevert(bytes("bad signer"));
        claimAs(1, user, 1 ether, sortedPair(OP1_PK, STRANGER_PK, d));
    }

    function test_claimRejectsTooFewSignatures() public {
        bytes32 d = digest(1, user, 1 ether);
        bytes[] memory s = new bytes[](1);
        s[0] = sig(OP1_PK, d);
        vm.expectRevert(bytes("not enough signatures"));
        claimAs(1, user, 1 ether, s);
    }

    function test_claimCannotReplayLockNonce() public {
        bytes32 d = digest(7, user, 1 ether);
        bytes[] memory s = sortedPair(OP1_PK, OP2_PK, d);
        claimAs(7, user, 1 ether, s);
        vm.expectRevert(bytes("claimed"));
        claimAs(7, user, 1 ether, s);
    }

    function test_signatureIsBoundToRecipientAndAmount() public {
        bytes32 d = digest(2, user, 1 ether);
        bytes[] memory s = sortedPair(OP1_PK, OP2_PK, d);
        vm.expectRevert(bytes("bad signer"));
        claimAs(2, address(0xBAD), 1 ether, s);
        vm.expectRevert(bytes("bad signer"));
        claimAs(2, user, 2 ether, s);
    }

    function test_claimRejectsSignaturesForAnotherChain() public {
        // Operators signed for Base mainnet; the token is on Base Sepolia.
        vm.chainId(8453);
        bytes32 d = digest(3, user, 1 ether);
        bytes[] memory s = sortedPair(OP1_PK, OP2_PK, d);
        vm.chainId(84532);
        vm.expectRevert(bytes("bad signer"));
        claimAs(3, user, 1 ether, s);
    }

    function test_claimPerTxCapAndRecipient() public {
        bytes32 d = digest(1, user, 100 ether + 1);
        vm.expectRevert(bytes("amount"));
        claimAs(1, user, 100 ether + 1, sortedPair(OP1_PK, OP2_PK, d));
        d = digest(1, user, 0);
        vm.expectRevert(bytes("amount"));
        claimAs(1, user, 0, sortedPair(OP1_PK, OP2_PK, d));
        d = digest(1, address(0), 1 ether);
        vm.expectRevert(bytes("recipient"));
        claimAs(1, address(0), 1 ether, sortedPair(OP1_PK, OP2_PK, d));
    }

    function test_dailyMintLimit() public {
        for (uint64 i = 0; i < 10; i++) {
            bytes32 d = digest(i, user, 100 ether);
            claimAs(i, user, 100 ether, sortedPair(OP1_PK, OP2_PK, d));
        }
        assertEq(token.balanceOf(user), 1_000 ether);
        bytes32 d = digest(10, user, 1 ether);
        vm.expectRevert(bytes("daily limit"));
        claimAs(10, user, 1 ether, sortedPair(OP1_PK, OP2_PK, d));
        vm.warp(block.timestamp + 1 days);
        claimAs(10, user, 1 ether, sortedPair(OP1_PK, OP2_PK, d));
        assertEq(token.balanceOf(user), 1_001 ether);
    }

    function test_guardianPauseBlocksClaimAndBurn() public {
        vm.expectRevert(bytes("guardian only"));
        token.setPaused(true);
        vm.prank(guardian);
        token.setPaused(true);
        bytes32 d = digest(1, user, 1 ether);
        vm.expectRevert(bytes("paused"));
        claimAs(1, user, 1 ether, sortedPair(OP1_PK, OP2_PK, d));
        vm.prank(user);
        vm.expectRevert(bytes("paused"));
        token.burnToBBC(bytes32(uint256(1)), 1 ether);
        vm.prank(guardian);
        token.setPaused(false);
        claimAs(1, user, 1 ether, sortedPair(OP1_PK, OP2_PK, d));
    }

    function test_burnCapsAndRecipient() public {
        bytes32 d = digest(1, user, 100 ether);
        claimAs(1, user, 100 ether, sortedPair(OP1_PK, OP2_PK, d));
        vm.startPrank(user);
        vm.expectRevert(bytes("amount"));
        token.burnToBBC(bytes32(uint256(1)), 0);
        vm.expectRevert(bytes("amount"));
        token.burnToBBC(bytes32(uint256(1)), 100 ether + 1);
        vm.expectRevert(bytes("recipient"));
        token.burnToBBC(bytes32(0), 1 ether);
        vm.expectEmit(true, true, false, true);
        emit WrappedBBC.Burned(0, user, bytes32(uint256(0x22)), 40 ether);
        token.burnToBBC(bytes32(uint256(0x22)), 40 ether);
        token.burnToBBC(bytes32(uint256(0x22)), 60 ether);
        vm.stopPrank();
        assertEq(token.burnNonce(), 2);
        assertEq(token.balanceOf(user), 0);
    }
}
