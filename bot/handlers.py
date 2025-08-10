import logging
from datetime import datetime
from typing import Optional

from telebot import types
from telebot.types import Message

from bot.antispam import AntiSpam
from config.settings import Config

logger = logging.getLogger(__name__)
antispam = AntiSpam()


def setup_handlers(bot):
    @bot.message_handler(content_types=['text', 'photo', 'document', 'video'])
    def handle_message(message: Message):
        try:
            if not should_process_message(bot, message):
                return

            text = extract_message_text(message)
            if text and antispam.is_spam(text):
                process_spam_message(bot, message)

        except Exception as e:
            logger.error(f"Ошибка обработки сообщения: {e}", exc_info=True)

    def should_process_message(bot, message: Message) -> bool:
        if message.chat.type not in ['group', 'supergroup']:
            return False

        if message.from_user.id in Config.WHITELIST:
            return False

        return not is_chat_admin(bot, message)

    def extract_message_text(message: Message) -> Optional[str]:
        return message.text or message.caption

    def is_chat_admin(bot, message: Message) -> bool:
        try:
            member = bot.get_chat_member(message.chat.id, message.from_user.id)
            return member.status in ['administrator', 'creator']
        except Exception as e:
            logger.error(f"Ошибка проверки прав: {e}")
            return False

    def process_spam_message(bot, message: Message):
        try:
            bot.delete_message(message.chat.id, message.message_id)
            logger.info(f"Удален спам от {message.from_user.id}")

            if has_ban_permissions(bot, message.chat.id):
                ban_user(bot, message)
        except Exception as e:
            logger.error(f"Ошибка обработки спама: {e}")

    def has_ban_permissions(bot, chat_id) -> bool:
        try:
            bot_member = bot.get_chat_member(chat_id, bot.get_me().id)
            return (bot_member.status == 'administrator'
                    and bot_member.can_restrict_members)
        except Exception as e:
            logger.error(f"Ошибка проверки прав бота: {e}")
            return False

    def ban_user(bot, message: Message):
        try:
            bot.ban_chat_member(
                chat_id=message.chat.id,
                user_id=message.from_user.id,
                until_date=datetime.now() + Config.BAN_DURATION
            )
            bot.send_message(
                message.chat.id,
                f"Пользователь {message.from_user.first_name} заблокирован на {Config.BAN_DURATION.days} дней."
            )
        except Exception as e:
            logger.error(f"Ошибка бана: {e}")