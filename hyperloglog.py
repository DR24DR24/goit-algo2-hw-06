# -*- coding: utf-8 -*-
"""
Created on Sun Feb  1 11:38:53 2026

@author: i5
"""

import re
import time
import math
import mmh3



class HyperLogLog:
    def __init__(self, p=14):
        self.p = p
        self.m = 1 << p
        self.registers = [0] * self.m
        self.alpha = self._get_alpha()
        self.small_range_correction = 5 * self.m / 2

    def _get_alpha(self):
        if self.p <= 16:
            return 0.673
        elif self.p == 32:
            return 0.697
        else:
            return 0.7213 / (1 + 1.079 / self.m)

    def add(self, item):
        x = mmh3.hash(str(item), signed=False)
        j = x & (self.m - 1)
        w = x >> self.p
        self.registers[j] = max(self.registers[j], self._rho(w))

    def _rho(self, w):
        return len(bin(w)) - 2 if w > 0 else 32

    def count(self):
        Z = sum(2.0 ** -r for r in self.registers)
        E = self.alpha * self.m * self.m / Z

        if E <= self.small_range_correction:
            V = self.registers.count(0)
            if V > 0:
                return self.m * math.log(self.m / V)

        return E


# ==========================
# 1. Загрузка данных с фильтрацией некорректных строк
# ==========================

IP_REGEX = re.compile(
    r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
)

def load_ips_from_log(filepath):
    """
    Читает лог построчно, извлекает IP-адреса,
    игнорирует некорректные строки.
    """
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            match = IP_REGEX.search(line)
            if match:
                yield match.group(0)   # возвращаем найденный IP


# ==========================
# 2. Точный подсчёт через set
# ==========================

def exact_count_unique_ips(filepath):
    unique_ips = set()
    for ip in load_ips_from_log(filepath):
        unique_ips.add(ip)
    return len(unique_ips)


# ==========================
# 3. Приближённый подсчёт через HyperLogLog
# ==========================

def hll_count_unique_ips(filepath, p=14):
    hll = HyperLogLog(p=p)
    for ip in load_ips_from_log(filepath):
        hll.add(ip)
    return hll.count()


# ==========================
# 4. Сравнение по времени и результатам
# ==========================

def compare_methods(log_path):
    print("Запуск анализа...\n")

    # Точный метод
    start = time.time()
    exact = exact_count_unique_ips(log_path)
    exact_time = time.time() - start

    # HyperLogLog
    start = time.time()
    hll_estimate = hll_count_unique_ips(log_path, p=14)
    hll_time = time.time() - start

    # Вывод таблицы
    print("Результаты сравнения:")
    print(f"{'':30} Точный подсчёт   HyperLogLog")
    print(f"{'Уникальные элементы':30} {exact:12.1f} {hll_estimate:12.1f}")
    print(f"{'Время выполнения (сек.)':30} {exact_time:12.3f} {hll_time:12.3f}")


# ==========================
# Запуск
# ==========================

if __name__ == "__main__":
    LOG_FILE = "lms-stage-access.log"
    compare_methods(LOG_FILE)