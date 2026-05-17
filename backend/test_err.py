from fastapi.testclient import TestClient
from main import app
import traceback
import time

client = TestClient(app)

print("Testing signup...")
try:
    response = client.post("/signup", json={"email": "sim4@cybershield.net", "password": "pass"})
    print("STATUS CODE SIGNUP:", response.status_code)
except Exception as e:
    traceback.print_exc()

print("Testing login...")
try:
    t0 = time.time()
    response = client.post("/login", data={"username": "sim4@cybershield.net", "password": "pass"})
    print(f"STATUS CODE LOGIN: {response.status_code} in {time.time()-t0:.2f}s")
except Exception as e:
    traceback.print_exc()
