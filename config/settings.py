import os
from datetime import timedelta  # Добавлен импорт
from dotenv import load_dotenv

load_dotenv()

class Config:
    TELEGRAM_TOKEN = os.getenv("TELEGRAM_TOKEN")
    BAN_DURATION = timedelta(days=30)  # Теперь timedelta доступен
    WHITELIST = [12345678]  # ID доверенных пользователей