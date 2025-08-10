import re
from typing import Dict, List, Pattern, Optional
from datetime import datetime
import logging
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class SpamCheckResult:
    is_spam: bool
    matched_pattern: Optional[str]
    normalized_text: str


class AntiSpam:
    """
    Улучшенный класс для обнаружения спама с поддержкой:
    - нормализации похожих символов
    - расширенных паттернов
    - контекстного анализа
    """

    def __init__(self, custom_patterns: List[str] = None):
        self.similar_letters = self._init_similar_letters()
        self.spam_patterns = self._compile_patterns(custom_patterns or [])
        self.common_spam_keywords = self._init_spam_keywords()
        self.last_update = datetime.now()

    def _init_similar_letters(self) -> Dict[str, str]:
        """Расширенный словарь для замены похожих символов на кириллицу"""
        return {
            # Греческие буквы
            'Α': 'А', 'Β': 'В', 'Ε': 'Е', 'Ζ': 'З', 'Η': 'Н',
            'Ι': 'И', 'Κ': 'К', 'Μ': 'М', 'Ν': 'Н', 'Ο': 'О',
            'Ρ': 'Р', 'Τ': 'Т', 'Υ': 'У', 'Χ': 'Х', 'Ω': 'О',

            # Латиница (расширенный набор)
            'A': 'А', 'B': 'В', 'C': 'С', 'E': 'Е', 'F': 'Ф',
            'H': 'Н', 'I': 'И', 'J': 'Ј', 'K': 'К', 'L': 'Л',
            'M': 'М', 'N': 'Н', 'O': 'О', 'P': 'Р', 'Q': 'Q',
            'S': 'С', 'T': 'Т', 'X': 'Х', 'Y': 'У', 'Z': 'Ζ',

            # Строчные латинские
            'a': 'а', 'b': 'ь', 'c': 'с', 'd': 'д', 'e': 'е',
            'g': 'д', 'h': 'н', 'i': 'і', 'j': 'ј', 'k': 'к',
            'l': 'Ӏ', 'm': 'м', 'n': 'п', 'o': 'о', 'p': 'р',
            'q': 'q', 'r': 'г', 's': 'ѕ', 't': 'т', 'u': 'и',
            'v': 'ѵ', 'w': 'ш', 'x': 'х', 'y': 'у', 'z': 'z',

            # Цифры и спецсимволы
            '0': 'О', '1': 'І', '3': 'З', '4': 'Ч', '5': 'Ѕ',
            '6': 'Б', '7': 'Т', '8': 'В', '9': '҃',
            '$': 'S', '@': 'А', '¢': 'с', '†': 'Т', '‡': 'Т'
        }

    def _init_spam_keywords(self) -> List[str]:
        """Ключевые слова для быстрой проверки"""
        return [
            'шабаш', 'подработ', 'заработ', 'плачу',
            'срочн', 'набор', 'оплат', 'деньги',
            'пиши', 'звони', 'конце смен', 'час работы',
            'ваканс', 'предложен', 'мгновенн'
        ]

    def _compile_patterns(self, custom_patterns: List[str]) -> List[Pattern]:
        """Компиляция расширенных regex-паттернов для спама"""
        base_patterns = [
            # Финансовый спам
            r'\bсрочн[а-яё]*\s*наб[а-яё]*\b',
            r'\bзараб[а-яё]*\s*\d+[\s,.]*\d*\s*(?:р(?:уб)?(?:лей)?|к)\b',
            r'\bмгновенн[а-яё]*\s*оплат',
            r'\bденьг[а-яё]*\s*(?:на|с)\s*карт',
            r'\b(?:перевод|оплат)[а-яё]*\s*\d+\s*р\b',

            # Подработка/шабашки
            r'\bшабаш[а-яё]*\b',
            r'\bподработ[а-яё]*\s*(?:срочн[а-яё]*|на\s*дому)\b',
            r'\bплачу\s*\d+[\s,.]*\d*\s*(?:р|руб|к)\b.*?\b(?:смен|час)\b',
            r'\bна\s*пару\s*час[а-яё]*\b',
            r'\b\d+\s*[-—]\s*\d+\s*(?:человек|чёл|работ)\b',

            # Мошенничество
            r'\b(?:л[её]гк|легк)[а-яё]*\s*зараб[а-яё]*\b',
            r'\b(?:подр[а-яё]*|инструкц)[а-яё]*\s*в\s*описан',
            r'\b(?:бесплатн|платн)[а-яё]*\s*(?:курс|обучен|деньги)\b',

            # Ссылки и контакты
            r'(?:https?://|www\.)(?:clck\.ru|bit\.ly|t\.co|vk\.cc)\b',
            r'\b(?:пиши|звони|писать|звон[иы])\s*[\(\[]?\d{3}[\)\]]?\s*\d{3}[\- ]?\d{2}[\- ]?\d{2}\b',

            # Общие паттерны
            r'\b[0-9]{4,}\s*(?:р|руб|к)\b',
            r'\b(?:ограничен|уник)[а-яё]*\s*предложен',
            r'\bваканс[а-яё]*\s*(?:без\s*опыт|студент)\b',
            r'\b(?:заработок|зарплата)\s*от\s*\d+\s*т[ыс]?\b'
        ]

        all_patterns = base_patterns + custom_patterns
        compiled = []

        for pattern in all_patterns:
            try:
                compiled.append(re.compile(pattern, re.IGNORECASE | re.UNICODE))
            except re.error as e:
                logger.warning(f"Некорректный regex-паттерн '{pattern}': {e}")

        return compiled

    def normalize_text(self, text: str) -> str:
        """Нормализует текст с заменой похожих символов"""
        if not text:
            return ''

        normalized = []
        for c in text:
            # Сначала проверяем полные совпадения
            replacement = self.similar_letters.get(c)
            if replacement is not None:
                normalized.append(replacement)
            # Затем проверяем case-insensitive совпадения
            elif c.lower() in self.similar_letters:
                normalized.append(self.similar_letters[c.lower()])
            else:
                normalized.append(c)

        return ''.join(normalized)

    def contains_spam_keywords(self, text: str) -> bool:
        """Быстрая проверка по ключевым словам"""
        lower_text = text.lower()
        return any(keyword in lower_text for keyword in self.common_spam_keywords)

    def is_spam(self, text: str) -> SpamCheckResult:
        """
        Проверяет текст на спам с возвратом подробного результата

        :param text: Текст для проверки
        :return: SpamCheckResult с деталями
        """
        if not text or not isinstance(text, str):
            return SpamCheckResult(False, None, "")

        normalized = self.normalize_text(text)

        # Быстрая проверка по ключевым словам
        if not self.contains_spam_keywords(normalized):
            return SpamCheckResult(False, None, normalized)

        # Подробная проверка по паттернам
        for pattern in self.spam_patterns:
            if pattern.search(normalized):
                logger.debug(f"Сработал паттерн: {pattern.pattern}")
                return SpamCheckResult(True, pattern.pattern, normalized)

        # Контекстная проверка для комбинаций
        if self._check_context(normalized):
            return SpamCheckResult(True, "context_rule", normalized)

        return SpamCheckResult(False, None, normalized)

    def _check_context(self, text: str) -> bool:
        """Проверка контекстных правил"""
        # Комбинация: контакт + сумма денег
        contact_words = ['пиши', 'звони', 'писАть', 'зван', 'контакты']
        money_pattern = r'\b\d+\s*(?:р|руб|к)\b'

        has_contact = any(re.search(rf'\b{word}\b', text, re.I) for word in contact_words)
        has_money = re.search(money_pattern, text)

        if has_contact and has_money:
            return True

        # Комбинация: работа + срочно + оплата
        work_words = ['работа', 'подработка', 'вакансия']
        urgent_words = ['срочно', 'быстро', 'срочн']

        has_work = any(re.search(rf'\b{word}\b', text, re.I) for word in work_words)
        has_urgent = any(re.search(rf'\b{word}\b', text, re.I) for word in urgent_words)
        has_payment = re.search(r'\b(?:плат[а-яё]+|оплат[а-яё]+)\b', text, re.I)

        if has_work and (has_urgent or has_payment):
            return True

        return False

    def add_pattern(self, pattern: str):
        """Добавляет новый паттерн для проверки спама"""
        try:
            compiled = re.compile(pattern, re.IGNORECASE | re.UNICODE)
            self.spam_patterns.append(compiled)
            self.last_update = datetime.now()
        except re.error as e:
            logger.error(f"Ошибка компиляции паттерна: {e}")

    def reload_patterns(self, new_patterns: List[str]):
        """Полностью обновляет список паттернов"""
        self.spam_patterns = self._compile_patterns(new_patterns)
        self.last_update = datetime.now()