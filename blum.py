# -*- coding: utf-8 -*-
"""
Created on Sun Feb  1 11:22:52 2026

@author: i5
"""

import mmh3

class BloomFilter:
    def __init__(self, size, num_hashes):
        self.size = size
        self.num_hashes = num_hashes
        self.bit_array = [0] * size

    def _validate_item(self, item):
        """
        Перевірка коректності пароля.
        Порожні або некоректні значення не додаються у фільтр.
        """
        if not isinstance(item, str):
            return False
        if item.strip() == "":
            return False
        return True

    def add(self, item):
        if not self._validate_item(item):
            return  # Ігноруємо некоректні значення

        for i in range(self.num_hashes):
            index = mmh3.hash(item, i) % self.size
            self.bit_array[index] = 1

    def contains(self, item):
        if not self._validate_item(item):
            return False  # Некоректний пароль вважаємо "неіснуючим"

        for i in range(self.num_hashes):
            index = mmh3.hash(item, i) % self.size
            if self.bit_array[index] == 0:
                return False
        return True


def check_password_uniqueness(bloom_filter, passwords):
    """
    Перевіряє список паролів на унікальність за допомогою фільтра Блума.

    Повертає словник:
    { пароль: "вже використаний" / "унікальний" }
    """

    results = {}

    for pwd in passwords:
        # Обробка некоректних значень
        if not isinstance(pwd, str) or pwd.strip() == "":
            results[pwd] = "некоректне значення"
            continue

        if bloom_filter.contains(pwd):
            results[pwd] = "вже використаний"
        else:
            results[pwd] = "унікальний"
            bloom_filter.add(pwd)  # додаємо у фільтр після перевірки

    return results


if __name__ == "__main__":
    # Ініціалізація фільтра Блума
    bloom = BloomFilter(size=1000, num_hashes=3)

    # Додавання існуючих паролів
    existing_passwords = ["password123", "admin123", "qwerty123"]
    for password in existing_passwords:
        bloom.add(password)

    # Перевірка нових паролів
    new_passwords_to_check = ["password123", "newpassword", "admin123", "guest"]
    results = check_password_uniqueness(bloom, new_passwords_to_check)

    # Виведення результатів
    for password, status in results.items():
        print(f"Пароль '{password}' — {status}.")