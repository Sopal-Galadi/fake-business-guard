"""A normal employee: logs in and looks up a few customers."""
import json
from urllib.request import Request, urlopen

from settings import BASE, PASSWORD, USERNAME

login = Request(f"{BASE}/login",
                data=json.dumps({"username": USERNAME, "password": PASSWORD}).encode(),
                headers={"Content-Type": "application/json"})
token = json.load(urlopen(login))["token"]

lookup = Request(f"{BASE}/customers?limit=3", headers={"Authorization": token})
for customer in json.load(urlopen(lookup)):
    print(customer["name"], "-", customer["email"])
