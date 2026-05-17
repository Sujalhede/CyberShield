import httpx

def test(url):
    try:
        res = httpx.get(url, timeout=2.0)
        print(f"{url}: {res.status_code}")
    except Exception as e:
        print(f"{url} failed: {e}")

test("http://127.0.0.1:8000/")
test("http://localhost:8000/")
test("http://[::1]:8000/")
