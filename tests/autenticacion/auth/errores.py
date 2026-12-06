PASSWORD_POLICY_VIOLATION = "PASSWORD_POLICY_VIOLATION"
INVALID_AUTH_RESPONSE = "INVALID_AUTH_RESPONSE"
SESSION_CONTRACT_VIOLATION = "SESSION_CONTRACT_VIOLATION"
INSECURE_TRANSPORT = "INSECURE_TRANSPORT"

class ContratoError(ValueError):
    def __init__(self, code, message=""):
        super().__init__(message or code)
        self.code = code
