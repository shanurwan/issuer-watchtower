// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Deploys a production-shaped issuer stack on a local Anvil chain, from the
// upstream contracts at a pinned commit (see stack/up.sh). Every role sits
// on its own key, as in the upstream role matrix (ARCHITECTURE.md §6.1):
//
//   idx  role
//   0    deployer (must end up holding nothing)
//   1    governance multisig (timelock proposer)
//   2    ops multisig (token PAUSER, DOCUMENT, NAV emergencyUpdater)
//   3    subscriber wallet A (mint path)
//   4    redeemer wallet B (burn path)
//   5    compliance safe (whitelist admin, sanctions mirror admin)
//   6    NAV signer (KMS in phase 1)
//   7    sanctions keeper hot wallet
//   8,9  authorised participants (KYC'd)
//   10   attacker (never granted anything)
//   11   issuance pauser
//
// The timelock is deployed with delay 0 so the governance key can wire the
// stack in one run, then raises its own delay to 48 h as the last step.

import {Script, console} from "forge-std/Script.sol";
import {TimelockController} from "@openzeppelin/contracts/governance/TimelockController.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {GyldBondToken} from "../GyldBondToken.sol";
import {IssuanceManager} from "../IssuanceManager.sol";
import {TokenFactory} from "../TokenFactory.sol";
import {SanctionsOracleMirror} from "../SanctionsOracleMirror.sol";

contract Stack is Script {
    string constant MNEMONIC = "test test test test test test test test test test test junk";

    function key(uint32 i) internal pure returns (uint256) {
        return vm.deriveKey(MNEMONIC, i);
    }

    function addr(uint32 i) internal pure returns (address) {
        return vm.addr(vm.deriveKey(MNEMONIC, i));
    }

    TimelockController timelock;

    function gov(address target, bytes memory data, bytes32 salt) internal {
        vm.startBroadcast(key(1));
        timelock.schedule(target, 0, data, bytes32(0), salt, 0);
        timelock.execute(target, 0, data, bytes32(0), salt);
        vm.stopBroadcast();
    }

    function run() external {
        address deployer = addr(0);
        address[] memory proposers = new address[](1);
        proposers[0] = addr(1);
        address[] memory executors = new address[](1);
        executors[0] = address(0);

        // Sanctions list seed: one real OFAC-listed address, so the mirror
        // answers "flagged" for something from block one.
        address seedFlagged = vm.envAddress("SEED_SANCTIONED");

        vm.startBroadcast(key(0));
        timelock = new TimelockController(0, proposers, executors, address(0));

        SanctionsOracleMirror mirror = new SanctionsOracleMirror(addr(5), addr(7), address(0));

        IssuanceManager imImpl = new IssuanceManager();
        IssuanceManager im = IssuanceManager(
            address(
                new ERC1967Proxy(
                    address(imImpl), abi.encodeCall(IssuanceManager.initialize, (deployer, addr(3), addr(4)))
                )
            )
        );
        GyldBondToken bondImpl = new GyldBondToken();
        TokenFactory factory = new TokenFactory(address(bondImpl), address(mirror), deployer);

        im.grantRole(im.WHITELIST_ADMIN_ROLE(), addr(5));
        im.grantRole(im.REGISTRAR_ROLE(), address(factory));
        im.grantRole(im.ISSUANCE_PAUSER_ROLE(), addr(11));
        im.grantRole(im.DEFAULT_ADMIN_ROLE(), address(timelock));
        im.revokeRole(im.DEFAULT_ADMIN_ROLE(), deployer);
        factory.transferOwnership(address(timelock));
        vm.stopBroadcast();

        vm.startBroadcast(key(7));
        address[] memory seed = new address[](1);
        seed[0] = seedFlagged;
        mirror.addToSanctionsList(seed);
        vm.stopBroadcast();

        gov(address(factory), abi.encodeCall(factory.acceptOwnership, ()), "accept");

        // Two real US corporate bonds, same series as the upstream DeployDevNet.
        bytes memory d1 = abi.encodeCall(
            factory.deployToken,
            ("Caterpillar Inc 3.7% 2028", "14913UBF6", "US14913UBF66", 1_851_811_200, addr(2), address(im), addr(6))
        );
        gov(address(factory), d1, "deploy_cat");
        bytes memory d2 = abi.encodeCall(
            factory.deployToken,
            ("Citigroup Inc 3.887% 2028", "172967LD1", "US172967LD18", 1_831_075_200, addr(2), address(im), addr(6))
        );
        gov(address(factory), d2, "deploy_citi");

        address cat = factory.tokenByIsin("US14913UBF66");
        address citi = factory.tokenByIsin("US172967LD18");

        vm.startBroadcast(key(5));
        im.addToWhitelist(addr(8));
        im.addToWhitelist(addr(9));
        vm.stopBroadcast();

        // Last step: the timelock raises its own delay to the production 48 h.
        gov(address(timelock), abi.encodeCall(timelock.updateDelay, (48 hours)), "delay48");

        string memory o = "stack";
        vm.serializeAddress(o, "timelock", address(timelock));
        vm.serializeAddress(o, "issuanceManager", address(im));
        vm.serializeAddress(o, "factory", address(factory));
        vm.serializeAddress(o, "sanctionsMirror", address(mirror));
        vm.serializeAddress(o, "tokenCAT", cat);
        vm.serializeAddress(o, "navCAT", factory.navFeedOf(cat));
        vm.serializeAddress(o, "forwarderCAT", factory.forwarderOf(cat));
        vm.serializeAddress(o, "tokenCITI", citi);
        vm.serializeAddress(o, "forwarderCITI", factory.forwarderOf(citi));
        string memory out = vm.serializeAddress(o, "navCITI", factory.navFeedOf(citi));
        vm.writeJson(out, vm.envOr("STACK_OUT", string("stack.json")));
        console.log(out);
    }
}
