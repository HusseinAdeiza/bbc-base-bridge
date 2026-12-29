// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Script, console2} from "forge-std/Script.sol";
import {TimelockController} from "@openzeppelin/contracts/governance/TimelockController.sol";
import {WrappedBBC} from "../src/WrappedBBC.sol";

/// @title DeployWrappedBBC
/// @notice Deploys WrappedBBC (and optionally an OpenZeppelin TimelockController admin) on
///         Base Sepolia (84532), local Anvil (31337), or Base Mainnet (8453, gated).
/// @dev NEVER run against Base Sepolia or Base Mainnet before Head of Security review passes
///      and the user grants explicit approval.
contract DeployWrappedBBC is Script {
    uint256 internal constant BASE_MAINNET = 8453;
    uint256 internal constant BASE_SEPOLIA = 84532;

    function run() external returns (WrappedBBC token, TimelockController timelock) {
        // Mainnet safety gate: fail closed unless explicitly opted in for a single deploy.
        if (block.chainid == BASE_MAINNET && !vm.envOr("ALLOW_BASE_MAINNET", false)) {
            revert("Base Mainnet deploy requires ALLOW_BASE_MAINNET=1");
        }

        string memory tokenName = vm.envOr(
            "TOKEN_NAME",
            block.chainid == BASE_MAINNET ? string("Wrapped BBC") : string("Wrapped BBC (Base Sepolia)")
        );
        string memory tokenSymbol = vm.envOr("TOKEN_SYMBOL", string("wBBC"));
        uint32 bbcChainId = uint32(vm.envOr("BBC_CHAIN_ID", uint256(3_149_922_305)));
        bytes32 bbcVault = vm.envBytes32("BBC_VAULT_HEX");

        address[] memory ops = new address[](3);
        ops[0] = vm.envAddress("OP1");
        ops[1] = vm.envAddress("OP2");
        ops[2] = vm.envAddress("OP3");
        uint256 threshold = vm.envOr("THRESHOLD", uint256(2));
        address admin = vm.envAddress("ADMIN");
        address guardian = vm.envAddress("GUARDIAN");
        bool deployTimelock = vm.envOr("DEPLOY_TIMELOCK", false);

        vm.startBroadcast();

        address effectiveAdmin = admin;
        if (deployTimelock) {
            uint256 defaultDelay = block.chainid == BASE_MAINNET ? 2 days : 60;
            uint256 minDelay = vm.envOr("TIMELOCK_DELAY", defaultDelay);
            address[] memory proposers = new address[](1);
            proposers[0] = admin;
            address[] memory executors = new address[](1);
            executors[0] = admin;
            // address(0) as timelock self-admin so only the timelock itself can reconfigure roles
            timelock = new TimelockController(minDelay, proposers, executors, address(0));
            effectiveAdmin = address(timelock);
        }

        token = new WrappedBBC(
            tokenName,
            tokenSymbol,
            bbcChainId,
            bbcVault,
            ops,
            threshold,
            effectiveAdmin,
            guardian
        );

        vm.stopBroadcast();

        // Post-deploy verification
        require(token.decimals() == 18, "decimals != 18");
        require(token.bbcChainId() == bbcChainId, "bbcChainId mismatch");
        require(token.bbcVault() == bbcVault, "bbcVault mismatch");
        require(token.threshold() == threshold, "threshold mismatch");
        require(token.operatorCount() == 3, "operatorCount != 3");
        require(token.isOperator(ops[0]) && token.isOperator(ops[1]) && token.isOperator(ops[2]), "ops mismatch");
        require(token.hasRole(token.DEFAULT_ADMIN_ROLE(), effectiveAdmin), "admin role missing");
        require(token.hasRole(token.PAUSER_ROLE(), guardian), "guardian role missing");
        require(!token.paused(), "unexpected pause");

        console2.log("WrappedBBC deployed at:", address(token));
        if (address(timelock) != address(0)) {
            console2.log("TimelockController deployed at:", address(timelock));
        }
        console2.log("Chain ID:", block.chainid);
        console2.log("BBC Chain ID:", bbcChainId);
    }
}
