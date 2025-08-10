import re
from typing import Dict, List, Pattern
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


class AntiSpam:
    """
    Класс для обнаружения спама в текстах сообщений
    с поддержкой нормализации похожих символов
    """

    def __init__(self, custom_patterns: List[str] = None):
        """
        Инициализация с возможностью добавления кастомных паттернов

        :param custom_patterns: Дополнительные regex-паттерны для спама
        """
        self.similar_letters = self._init_similar_letters()
        self.spam_patterns = self._compile_patterns(custom_patterns or [])
        self.last_update = datetime.now()

    def _init_similar_letters(self) -> Dict[str, str]:
        """Словарь для замены похожих символов на кириллицу"""
        return {
            # Греческие буквы
            'Α': 'А', 'Β': 'В', 'Ε': 'Е', 'Ζ': 'З', 'Η': 'Н',
            'Ι': 'И', 'Κ': 'К', 'Μ': 'М', 'Ν': 'Н', 'Ο': 'О',
            'Ρ': 'Р', 'Τ': 'Т', 'Υ': 'У', 'Χ': 'Х',

            # Латиница
            'A': 'А', 'B': 'В', 'C': 'С', 'E': 'Е', 'H': 'Н',
            'I': 'И', 'J': 'Ј', 'K': 'К', 'M': 'М', 'O': 'О',
            'P': 'Р', 'S': 'С', 'T': 'Т', 'X': 'Х', 'Y': 'У',

            # Цифры и спецсимволы
            '0': 'О', '3': 'З', '4': 'Ч', '6': 'Б', '8': 'В',
            '$': 'S', '@': 'А',

            # Строчные буквы
            'a': 'а', 'c': 'с', 'e': 'е', 'o': 'о', 'p': 'р',
            'x': 'х', 'y': 'у', 's': 'с'
        }

    def _compile_patterns(self, custom_patterns: List[str]) -> List[Pattern]:
        """Компиляция regex-паттернов для спама"""
        base_patterns = [
            # Финансовый спам
            r'\bсрочн[а-я]*\s*наб[а-я]*\b',
            r'\bзараб[а-я]*\s*\d+\s*р\b',
            r'\bмгновенн[а-я]*\s*оплат',
            r'\bденьг[а-я]*\s*на\s*карт',

            # Мошенничество
            r'\b(?:л[её]гк|легк)[а-я]*\s*зараб[а-я]*\b',
            r'\b(?:подр[а-я]*|инструкц)[а-я]*\s*в\s*описан',

            # Ссылки
            r'https?://(?:clck\.ru|bit\.ly|t\.co)\b',
            r'\b(?:бесплатн|платн)[а-я]*\s*(?:курс|обучен)',

            # Общие
            r'\b[0-9]{4,}\s*р(?:уб)?\b',
            r'\b(?:ограничен|уник)[а-я]*\s*предложен'
        ]

        all_patterns = base_patterns + custom_patterns
        compiled = []

        for pattern in all_patterns:
            try:
                compiled.append(re.compile(pattern, re.IGNORECASE))
            except re.error as e:
                logger.warning(f"Некорректный regex-паттерн '{pattern}': {e}")

        return compiled

    def normalize_text(self, text: str) -> str:
        """
        Нормализует текст, заменяя похожие символы на кириллицу

        :param text: Исходный текст
        :return: Нормализованный текст
        """
        if not text:
            return ''

        return ''.join(self.similar_letters.get(c, c) for c in text)

    def is_spam(self, text: str) -> bool:
        """
        Проверяет текст на наличие спама

        :param text: Текст для проверки
        :return: True если обнаружен спам
        """
        if not text or not isinstance(text, str):
            return False

        normalized = self.normalize_text(text)

        for pattern in self.spam_patterns:
            if pattern.search(normalized):
                logger.debug(f"Сработал паттерн: {pattern.pattern}")
                return True

        return False

    def add_pattern(self, pattern: str):
        """Добавляет новый паттерн для проверки спама"""
        try:
            compiled = re.compile(pattern, re.IGNORECASE)
            self.spam_patterns.append(compiled)
            self.last_update = datetime.now()
        except re.error as e:
            logger.error(f"Ошибка компиляции паттерна: {e}")

    def reload_patterns(self, new_patterns: List[str]):
        """Полностью обновляет список паттернов"""
        self.spam_patterns = self._compile_patterns(new_patterns)
        self.last_update = datetime.now()