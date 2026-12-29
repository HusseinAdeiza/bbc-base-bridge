// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {TimelockController} from "@openzeppelin/contracts/governance/TimelockController.sol";
import {DeployWrappedBBC} from "../script/DeployWrappedBBC.s.sol";

contract DeployWrappedBBCTest is Test {
    DeployWrappedBBC internal deployer;

    function setUp() public {
        vm.chainId(84532);
        deployer = new DeployWrappedBBC();
        vm.setEnv("BBC_CHAIN_ID", "3149922307");
        vm.setEnv("BBC_VAULT_HEX", "0xabababababababababababababababababababababababababababababababab");
        vm.setEnv("OP1", "0x1000000000000000000000000000000000000001");
        vm.setEnv("OP2", "0x1000000000000000000000000000000000000002");
        vm.setEnv("OP3", "0x1000000000000000000000000000000000000003");
        vm.setEnv("THRESHOLD", "2");
        vm.setEnv("DEPLOY_TIMELOCK", "true");
        vm.setEnv("TIMELOCK_DELAY", "60");
        vm.setEnv("ADMIN", "0x2000000000000000000000000000000000000001");
        vm.setEnv("GUARDIAN", "0x2000000000000000000000000000000000000002");
    }

    // One sequential test: these cases share process-wide environment variables.
    function test_deployRequiresPositiveDelayAndNonzeroRoles() public {
        vm.setEnv("TIMELOCK_DELAY", "0");
        vm.expectRevert("TIMELOCK_DELAY must be greater than 0");
        deployer.run();
        vm.setEnv("TIMELOCK_DELAY", "60");

        vm.setEnv("ADMIN", "0x0000000000000000000000000000000000000000");
        vm.expectRevert("ADMIN must not be zero");
        deployer.run();
        vm.setEnv("ADMIN", "0x2000000000000000000000000000000000000001");

        vm.setEnv("GUARDIAN", "0x0000000000000000000000000000000000000000");
        vm.expectRevert("GUARDIAN must not be zero");
        deployer.run();
        vm.setEnv("GUARDIAN", "0x2000000000000000000000000000000000000002");

        (, TimelockController timelock) = deployer.run();
        assertEq(timelock.getMinDelay(), 60);
    }
}
