"""Общие структуры данных, которыми обмениваются модули проверок."""

from dataclasses import dataclass


@dataclass
class CheckResult:
    """Результат одного критерия проверки.

    Attributes:
        key (str): Машинное имя критерия, совпадает с ключом в таблице
            весов (например, ``"ip_address"``).
        title (str): Название критерия для пользователя.
        triggered (bool): ``True``, если найден признак фишинга.
        severity (float): Сила признака от 0.0 (нет) до 1.0 (явный).
        details (str): Понятное пользователю пояснение результата.
        skipped (bool): ``True``, если проверку выполнить не удалось
            (например, нет сети); такой критерий не учитывается в
            итоговой вероятности.
    """

    key: str
    title: str
    triggered: bool
    severity: float
    details: str
    skipped: bool = False
