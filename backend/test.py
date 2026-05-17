import httpx
import sys
import asyncio

async def test():
    try:
        async with httpx.AsyncClient() as client:
            res = await client.post("http://127.0.0.1:8000/login", data={"username": "simulator@cybershield.net", "password": "simulator_pass"})
            print(f"Login: {res.status_code}")
            
            token = res.json().get('access_token')
            if not token:
                print("No token!")
                return
            
            headers = {"Authorization": f"Bearer {token}"}
            res2 = await client.post("http://127.0.0.1:8000/api/simulator/start", headers=headers)
            print(f"Start: {res2.status_code} {res2.text}")
            
    except Exception as e:
        print(f"Error: {e}")

if __name__ == '__main__':
    asyncio.run(test())
