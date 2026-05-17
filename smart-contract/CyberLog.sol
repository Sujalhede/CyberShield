// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract CyberLog {
    struct SecurityLog {
        string logHash;
        uint256 timestamp;
    }

    SecurityLog[] public logs;

    event LogStored(string logHash, uint256 timestamp);

    function storeLog(string memory _hash) public {
        logs.push(SecurityLog({
            logHash: _hash,
            timestamp: block.timestamp
        }));
        emit LogStored(_hash, block.timestamp);
    }

    function getLogsCount() public view returns (uint256) {
        return logs.length;
    }

    function getLog(uint256 index) public view returns (string memory, uint256) {
        require(index < logs.length, "Index out of bounds");
        return (logs[index].logHash, logs[index].timestamp);
    }
}
