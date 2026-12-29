// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Script, console2} from "forge-std/Script.sol";
import {WrappedBBC} from "../src/WrappedBBC.sol";

/// @title TestClaimAndBurn
/// @notice Rehearses a 2-of-3 EIP-712 claim and burnToBBC on Base Sepolia (84532) or Anvil (31337).
/// @dev Refuses to run on Base Mainnet (8453). Uses throwaway test keys only.
contract TestClaimAndBurn is Script {
    function _signPairSorted(
        uint256 pk1,
        uint256 pk2,
        bytes32 digest
    ) internal pure returns (bytes[] memory sigs) {
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(pk1, digest);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(pk2, digest);
        sigs = new bytes[](2);
        if (vm.addr(pk1) < vm.addr(pk2)) {
            sigs[0] = abi.encodePacked(r1, s1, v1);
            sigs[1] = abi.encodePacked(r2, s2, v2);
        } else {
            sigs[0] = abi.encodePacked(r2, s2, v2);
            sigs[1] = abi.encodePacked(r1, s1, v1);
        }
    }

    function run() external {
        require(block.chainid != 8453, "refusing to run test rehearsal on Base Mainnet");

        WrappedBBC token = WrappedBBC(vm.envAddress("TOKEN"));
        address recipient = vm.envAddress("TEST_RECIPIENT");
        bytes32 bbcReturnAddr = vm.envBytes32("TEST_BBC_TO");
        bytes32 bbcTxId = vm.envOr("TEST_BBC_TXID", keccak256(abi.encode("sepolia-e2e", block.number)));
        uint32 eventIdx = uint32(vm.envOr("TEST_BBC_EVENT_IDX", uint256(0)));
        uint64 lockNonce = uint64(vm.envOr("TEST_LOCK_NONCE", uint256(1)));
        uint256 amount = vm.envOr("TEST_AMOUNT", uint256(1 ether));

        bytes32 digest = token.claimDigest(bbcTxId, eventIdx, lockNonce, recipient, amount);
        bytes[] memory sigs = _signPairSorted(
            vm.envUint("TEST_OP1_PK"),
            vm.envUint("TEST_OP2_PK"),
            digest
        );

        vm.startBroadcast();
        token.claim(bbcTxId, eventIdx, lockNonce, recipient, amount, sigs);
        token.burnToBBC(bbcReturnAddr, amount);
        vm.stopBroadcast();

        require(token.isClaimed(bbcTxId, eventIdx), "claim not recorded");
        console2.log("E2E claim + burn succeeded. Final burnNonce:", token.burnNonce());
    }
}
