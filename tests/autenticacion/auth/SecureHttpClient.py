class SecureHttpClient:

    def __init__(self, base_url, http_client):
        self.base_url = base_url
        self.http_client = http_client

    def post(self, endpoint, json):
        pass