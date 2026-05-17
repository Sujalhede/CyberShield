import httpx
import asyncio

async def test():
    async with httpx.AsyncClient(base_url='http://127.0.0.1:8000') as client:
        try:
            res = await client.post('/login', data={'username': 'simulator@cybershield.net', 'password': 'simulator_pass'})
            token = res.json().get('access_token')
            print('Login:', res.status_code)
            res2 = await client.post('/api/simulator/start', headers={'Authorization': f'Bearer {token}'})
            print('Start:', res2.status_code, res2.text)
        except Exception as e:
            print("Error:", e)

if __name__ == "__main__":
    asyncio.run(test())
