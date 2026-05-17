import asyncio
import websockets
import json

async def test_ws():
    uri = "ws://127.0.0.1:8000/ws/stream"
    try:
        async with websockets.connect(uri) as ws:
            print("Connected to WebSocket. Waiting for data...")
            while True:
                message = await asyncio.wait_for(ws.recv(), timeout=10.0)
                data = json.loads(message)
                print("Received:", data)
    except asyncio.TimeoutError:
        print("Timeout: No data received in 10 seconds.")
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    asyncio.run(test_ws())
