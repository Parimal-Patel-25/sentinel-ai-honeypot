import unittest
from unittest.mock import Mock, patch

from google.genai import errors

from gemini_client import (
    generate_response,
    is_retryable_error,
)


class TestGeminiClient(unittest.TestCase):

    @patch("gemini_client.client.models.generate_content")
    def test_successful_response(self, mock_generate):
        mock_generate.return_value = Mock(text="Hello from Gemini!")

        result = generate_response("Hello")

        self.assertEqual(result, "Hello from Gemini!")
        mock_generate.assert_called_once()

    @patch("gemini_client.time.sleep")
    @patch("gemini_client.client.models.generate_content")
    def test_retries_after_temporary_error(
        self, mock_generate, mock_sleep
    ):
        temporary_error = errors.APIError(
            code=503,
            response=Mock(),
            response_json={"error": {"message": "Temporary unavailable"}}
        )

        mock_generate.side_effect = [
            temporary_error,
            Mock(text="Successful retry!")
        ]

        result = generate_response("Hello")

        self.assertEqual(result, "Successful retry!")
        self.assertEqual(mock_generate.call_count, 2)
        mock_sleep.assert_called_once()

    @patch("gemini_client.time.sleep")
    @patch("gemini_client.client.models.generate_content")
    def test_fails_after_all_retries(
        self, mock_generate, mock_sleep
    ):
        temporary_error = errors.APIError(
            code=503,
            response=Mock(),
            response_json={"error": {"message": "Temporary unavailable"}}
        )

        mock_generate.side_effect = temporary_error

        with self.assertRaises(errors.APIError):
            generate_response("Hello")

        self.assertEqual(mock_generate.call_count, 3)
        self.assertEqual(mock_sleep.call_count, 2)

    @patch("gemini_client.client.models.generate_content")
    def test_does_not_retry_non_retryable_error(self, mock_generate):
        mock_generate.side_effect = ValueError("Invalid request")

        with self.assertRaises(ValueError):
            generate_response("Hello")

        mock_generate.assert_called_once()

    @patch("gemini_client.client.models.generate_content")
    def test_empty_response_raises_error(self, mock_generate):
        mock_generate.return_value = Mock(text="")

        with self.assertRaises(RuntimeError):
            generate_response("Hello")

    def test_retryable_error_detection(self):
        error = errors.APIError(
            code=503,
            response=Mock(),
            response_json={"error": {"message": "Unavailable"}}
        )

        self.assertTrue(is_retryable_error(error))

    def test_non_retryable_error_detection(self):
        error = ValueError("Invalid input")

        self.assertFalse(is_retryable_error(error))


if __name__ == "__main__":
    unittest.main()