CALENDAR_REQUIRED = "calendar_id_required"
ERROR_MESSAGES = {CALENDAR_REQUIRED: "캘린더를 지정해 주세요."}


class BridgeError(Exception):
    """Only stable, public error codes are permitted across the boundary."""

    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status = status
        self.code = code
