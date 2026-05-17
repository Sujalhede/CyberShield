import sys
import os

sys.path.append(os.getcwd())

import main

test_flow = {
    "ip": "192.168.1.10",
    "Flow_Duration": 1000,
    "Total_Fwd_Packets": 5000,
    "Total_Backward_Packets": 1000,
    "Flow_Bytes/s": 50000,
    "Flow_Packets/s": 1000,
    "Fwd_Packet_Length_Max": 1400,
    "Bwd_Packet_Length_Max": 1400,
    "Flow_IAT_Mean": 50,
    "Fwd_IAT_Mean": 40,
    "Active_Mean": 500,
    "Idle_Mean": 2000,
}

try:
    result = main.predict_flow(test_flow)
    print("Local Predict Flow Result:", result)
except Exception as e:
    print("Local Predict Flow Error:", e)
