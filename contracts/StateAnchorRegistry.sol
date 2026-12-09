// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @notice Stores application roots, not the EVM stateRoot. Research devnet.
contract StateAnchorRegistry {
    struct Anchor { bytes32 root; uint256 blockNumber; bool exists; }
    address public immutable authority;
    bool public hasLatest;
    uint64 public latestVersion;
    bytes32 public latestRoot;
    mapping(uint64 => Anchor) private anchors;
    error Unauthorized();
    error NonIncreasingVersion();
    event StateAnchored(uint64 indexed version, bytes32 indexed root, uint256 blockNumber);

    constructor() { authority = msg.sender; }
    function anchor(uint64 version, bytes32 root) external {
        if (msg.sender != authority) revert Unauthorized();
        if (hasLatest && version <= latestVersion) revert NonIncreasingVersion();
        anchors[version] = Anchor(root, block.number, true);
        hasLatest = true;
        latestVersion = version;
        latestRoot = root;
        emit StateAnchored(version, root, block.number);
    }
    function getAnchor(uint64 version) external view returns (bytes32, uint256, bool) {
        Anchor memory a = anchors[version];
        return (a.root, a.blockNumber, a.exists);
    }
    function latestAnchor() external view returns (bool, uint64, bytes32, uint256) {
        return (hasLatest, latestVersion, latestRoot, anchors[latestVersion].blockNumber);
    }
}
