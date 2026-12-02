PASSWORD_POLICY_VIOLATION = "PASSWORD_POLICY_VIOLATION"

class ContratoError(ValueError):
    def __init__(self, code, message=""):
        super().__init__(message or code)
        self.code = code
