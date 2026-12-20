import requests

def handler(base_url, path):
    return requests.get(f'{base_url}{path}')
