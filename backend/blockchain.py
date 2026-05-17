import os
import json
from web3 import Web3
from dotenv import load_dotenv

load_dotenv()

# We provide the compiled ABI of CyberLog.sol below for simplicity
CYBERLOG_ABI = [
    {
      "anonymous": False,
      "inputs": [
        { "indexed": False, "internalType": "string", "name": "logHash", "type": "string" },
        { "indexed": False, "internalType": "uint256", "name": "timestamp", "type": "uint256" }
      ],
      "name": "LogStored",
      "type": "event"
    },
    {
      "inputs": [ { "internalType": "uint256", "name": "index", "type": "uint256" } ],
      "name": "getLog",
      "outputs": [
        { "internalType": "string", "name": "", "type": "string" },
        { "internalType": "uint256", "name": "", "type": "uint256" }
      ],
      "stateMutability": "view",
      "type": "function"
    },
    {
      "inputs": [],
      "name": "getLogsCount",
      "outputs": [ { "internalType": "uint256", "name": "", "type": "uint256" } ],
      "stateMutability": "view",
      "type": "function"
    },
    {
      "inputs": [ { "internalType": "uint256", "name": "", "type": "uint256" } ],
      "name": "logs",
      "outputs": [
        { "internalType": "string", "name": "logHash", "type": "string" },
        { "internalType": "uint256", "name": "timestamp", "type": "uint256" }
      ],
      "stateMutability": "view",
      "type": "function"
    },
    {
      "inputs": [ { "internalType": "string", "name": "_hash", "type": "string" } ],
      "name": "storeLog",
      "outputs": [],
      "stateMutability": "nonpayable",
      "type": "function"
    }
]

RPC_URL = os.getenv("WEB3_PROVIDER_URI", "http://127.0.0.1:8545")
CONTRACT_ADDRESS = os.getenv("CONTRACT_ADDRESS", "")

w3 = Web3(Web3.HTTPProvider(RPC_URL))

def store_log_on_chain(hash_data: str) -> str:
    """
    Sends the hash_data to the smart contract and returns the tx hash.
    Ensure CONTRACT_ADDRESS and Ganache are configured properly.
    """
    if not w3.is_connected():
        print(f"[FAIL] Web3 not connected to {RPC_URL}")
        return None
    if not CONTRACT_ADDRESS:
        print("[WARN] CONTRACT_ADDRESS not set in .env")
        return None

    try:
        w3.eth.default_account = w3.eth.accounts[0] # assuming ganache unlocked account 0
        
        contract = w3.eth.contract(address=w3.to_checksum_address(CONTRACT_ADDRESS), abi=CYBERLOG_ABI)
        
        tx_hash = contract.functions.storeLog(hash_data).transact()
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
        
        print(f"[OK] Stored log on-chain! Tx: {tx_hash.hex()}")
        return tx_hash.hex()
    except Exception as e:
        print(f"[FAIL] Blockchain Error: {str(e)}")
        return None
