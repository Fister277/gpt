import unittest

from network_diag import parse_ping_output


class PingParserTests(unittest.TestCase):
    def test_english_output(self):
        output = """
Reply from 1.2.3.4: bytes=32 time=10ms TTL=50
Reply from 1.2.3.4: bytes=32 time=12ms TTL=50
Reply from 1.2.3.4: bytes=32 time=11ms TTL=50
Reply from 1.2.3.4: bytes=32 time=9ms TTL=50
Ping statistics for 1.2.3.4:
    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 9ms, Maximum = 12ms, Average = 10ms
"""
        result = parse_ping_output(output, sent_default=4)
        self.assertEqual(result["avg"], 10.5)
        self.assertEqual(result["loss"], 0.0)
        self.assertEqual(result["received"], 4)
        self.assertEqual(result["jitter"], 3.0)

    def test_russian_output(self):
        output = """
Ответ от 1.2.3.4: число байт=32 время=10мс TTL=50
Ответ от 1.2.3.4: число байт=32 время=12мс TTL=50
Ответ от 1.2.3.4: число байт=32 время=11мс TTL=50
Ответ от 1.2.3.4: число байт=32 время=9мс TTL=50
Статистика Ping для 1.2.3.4:
    Пакетов: отправлено = 4, получено = 4, потеряно = 0 (0% потерь),
Приблизительное время приема-передачи в мс:
    Минимальное = 9мсек, Максимальное = 12мсек, Среднее = 10мсек
"""
        result = parse_ping_output(output, sent_default=4)
        self.assertEqual(result["avg"], 10.5)
        self.assertEqual(result["loss"], 0.0)
        self.assertEqual(result["received"], 4)
        self.assertEqual(result["jitter"], 3.0)

    def test_less_than_one_ms(self):
        output = """
Reply from 1.2.3.4: bytes=32 time<1ms TTL=50
Reply from 1.2.3.4: bytes=32 time<1ms TTL=50
Packets: Sent = 2, Received = 2, Lost = 0 (0% loss),
"""
        result = parse_ping_output(output, sent_default=2)
        self.assertEqual(result["avg"], 0.5)
        self.assertEqual(result["loss"], 0.0)
        self.assertIn("<1", result["note"])

    def test_real_zero_replies(self):
        output = """
Ping statistics for 1.2.3.4:
    Packets: Sent = 4, Received = 0, Lost = 4 (100% loss),
"""
        result = parse_ping_output(output, sent_default=4)
        self.assertIsNone(result["avg"])
        self.assertEqual(result["loss"], 100.0)
        self.assertIn("ICMP-ответов нет", result["note"])

    def test_unrecognized_output_is_unknown_not_100_percent(self):
        result = parse_ping_output("неизвестный вывод команды", sent_default=10)
        self.assertIsNone(result["loss"])
        self.assertIn("неизвестны", result["note"])

    def test_comma_decimal(self):
        output = """
Ответ от 1.2.3.4: число байт=32 время=1,5мс TTL=50
Пакетов: отправлено = 1, получено = 1, потеряно = 0 (0% потерь),
"""
        result = parse_ping_output(output, sent_default=1)
        self.assertEqual(result["avg"], 1.5)
        self.assertEqual(result["loss"], 0.0)


if __name__ == "__main__":
    unittest.main()
