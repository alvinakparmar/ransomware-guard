# blockchain_logger.py - Read-only queries (no private key)
from web3 import Web3
import json

INFURA_URL = "https://sepolia.infura.io/v3/4aabb7b6593b40909760ac44a632bfd8"
CONTRACT_ADDRESS = "0x67cb01AdD7bca8a46ff8AFE988B1E0D1ccfb9fbD"

CONTRACT_ABI = json.loads('[{"inputs":[{"internalType":"string","name":"_alertId","type":"string"},{"internalType":"string","name":"_reason","type":"string"},{"internalType":"string","name":"_evidence","type":"string"}],"name":"storeAlert","outputs":[],"stateMutability":"nonpayable","type":"function"},{"inputs":[],"name":"getAlertCount","outputs":[{"internalType":"uint256","name":"","type":"uint256"}],"stateMutability":"view","type":"function"},{"inputs":[{"internalType":"uint256","name":"index","type":"uint256"}],"name":"getAlert","outputs":[{"internalType":"uint256","name":"timestamp","type":"uint256"},{"internalType":"string","name":"alertId","type":"string"},{"internalType":"string","name":"reason","type":"string"},{"internalType":"string","name":"evidence","type":"string"},{"internalType":"address","name":"reporter","type":"address"}],"stateMutability":"view","type":"function"}]')

w3 = Web3(Web3.HTTPProvider(INFURA_URL))

def get_alert_count():
    try:
        contract = w3.eth.contract(address=CONTRACT_ADDRESS, abi=CONTRACT_ABI)
        return contract.functions.getAlertCount().call()
    except Exception as e:
        print(f"Error getting count: {e}")
        return 0

def get_alert(index):
    try:
        contract = w3.eth.contract(address=CONTRACT_ADDRESS, abi=CONTRACT_ABI)
        return contract.functions.getAlert(index).call()
    except Exception as e:
        print(f"Error getting alert: {e}")
        return None