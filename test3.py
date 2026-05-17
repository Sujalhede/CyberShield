import time
from backend.model_training import predict_single

def test():
    flow = {
        "ip": "127.0.0.1",
        "Flow_Duration": 1000,
        "Total_Fwd_Packets": 100,
        "Total_Backward_Packets": 50,
        "Flow_Bytes/s": 5000,
        "Flow_Packets/s": 50,
        "Fwd_Packet_Length_Max": 100,
        "Bwd_Packet_Length_Max": 80,
        "Flow_IAT_Mean": 500,
        "Fwd_IAT_Mean": 400,
        "Active_Mean": 0,
        "Idle_Mean": 0,
    }
    t1 = time.time()
    res = predict_single(flow)
    print("Done in", time.time() - t1, "seconds", res)

if __name__ == '__main__':
    test()
