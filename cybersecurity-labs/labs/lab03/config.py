DOMAIN_TITLE = "Облік подій поштової безпеки"
DOMAIN_DESCRIPTION = (
    "Реєстр спостережень поштової безпеки (категорії: phishing, malicious_attachment, spam; "
    "показник value — кількість подій у спостереженні в одиницях events, поріг уваги — 10)."
)
UNIT_NAME = "events"
THRESHOLD_VALUE = 10
ALLOWED_STATUSES = ("new", "in_progress", "done")
DEFAULT_LIMIT = 20
MAX_LIMIT = 100
MAX_BULK_ITEMS = 100
