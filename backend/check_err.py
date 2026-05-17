import urllib.request
import json
import ssl

req = urllib.request.Request(
    'http://127.0.0.1:8000/signup', 
    data=json.dumps({'email': 'test3@test.com', 'password': 'pass'}).encode('utf-8'),
    headers={'Content-Type': 'application/json'}
)

try:
    r = urllib.request.urlopen(req)
    print(r.read())
except Exception as e:
    print(e.read())
