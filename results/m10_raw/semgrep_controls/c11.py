import requests

def handler(base_url, path):
    return requests.get(base_url + path)
