import os
import json
from web3 import Web3
from solcx import compile_source, install_solc

print("Installing solc version 0.8.0... (this might take a minute)")
install_solc("0.8.0")

# Load smart contract source
with open("CyberLog.sol", "r") as f:
    contract_source = f.read()

# Compile the contract
compiled_sol = compile_source(
    contract_source,
    output_values=["abi", "bin"],
    solc_version="0.8.0"
)

# Extract ABI and Bytecode
contract_id, contract_interface = compiled_sol.popitem()
abi = contract_interface["abi"]
bytecode = contract_interface["bin"]

# Save ABI to json for reference
with open("CyberLogABI.json", "w") as f:
    json.dump(abi, f, indent=4)

w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))

if not w3.is_connected():
    print("❌ Failed to connect to Ganache at http://127.0.0.1:8545")
    print("💡 Please make sure Ganache is running.")
    exit(1)

# Default to first unlocked Ganache account
w3.eth.default_account = w3.eth.accounts[0]

print(f"Deploying from account: {w3.eth.default_account}")
print("Deploying contract...")

CyberLogContract = w3.eth.contract(abi=abi, bytecode=bytecode)

# Submit the transaction that deploys the contract
tx_hash = CyberLogContract.constructor().transact()

# Wait for the transaction to be mined, and get the transaction receipt
tx_receipt = w3.eth.wait_for_transaction_receipt(tx_hash)

deployed_address = tx_receipt.contractAddress
print(f"✅ Contract deployed successfully!")
print(f"✅ Contract Address: {deployed_address}")
print(f"✅ Transaction Hash: {tx_receipt.transactionHash.hex()}")

print("\n🚀 IMPORTANT: Add the following line to your backend/.env file:")
print(f"CONTRACT_ADDRESS={deployed_address}")
