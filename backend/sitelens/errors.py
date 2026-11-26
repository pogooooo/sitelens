class ApiError(Exception):
    def __init__(self, status, code, message, *, retryable=False, details=None):
        self.status = status
        self.error = {'error': {'code': code, 'message': message, 'retryable': retryable}}
        if details is not None:
            self.error['error']['details'] = details
