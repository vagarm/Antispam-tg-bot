import telebot
from bot.handlers import setup_handlers
from config.settings import Config


def main():
    if not Config.TELEGRAM_TOKEN:
        print("Ошибка: TELEGRAM_TOKEN не найден!")
        return

    bot = telebot.TeleBot(Config.TELEGRAM_TOKEN)
    setup_handlers(bot)

    print("Бот запущен...")
    bot.infinity_polling()


if __name__ == "__main__":
    main()