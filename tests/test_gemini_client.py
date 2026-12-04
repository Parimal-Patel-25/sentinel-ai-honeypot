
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

    @patch("gemini_client.client.models.generate_content")
    def test_empty_prompt_rejected(self, mock_generate):
        with self.assertRaises(ValueError):
            generate_response("")

        mock_generate.assert_not_called()

    @patch("gemini_client.client.models.generate_content")
    def test_whitespace_prompt_rejected(self, mock_generate):
        with self.assertRaises(ValueError):
            generate_response("   ")

        mock_generate.assert_not_called()

    @patch("gemini_client.client.models.generate_content")
    def test_non_string_prompt_rejected(self, mock_generate):
        for invalid_input in [None, 123, [], {}]:
            with self.subTest(invalid_input=invalid_input):
                with self.assertRaises(ValueError):
                    generate_response(invalid_input)

        mock_generate.assert_not_called()

    @patch("gemini_client.client.models.generate_content")
    def test_prompt_exceeding_length_limit_rejected(self, mock_generate):
        with self.assertRaises(ValueError):
            generate_response("A" * 30001)

        mock_generate.assert_not_called()

    @patch("gemini_client.client.models.generate_content")
    def test_prompt_at_length_limit_accepted(self, mock_generate):
        mock_generate.return_value = Mock(text="Accepted")

        result = generate_response("A" * 30000)

        self.assertEqual(result, "Accepted")
        mock_generate.assert_called_once()

    @patch("gemini_client.client.models.generate_content")
    def test_empty_system_instruction_rejected(self, mock_generate):
        with self.assertRaises(ValueError):
            generate_response("Hello", system_instruction="")

        mock_generate.assert_not_called()

    @patch("gemini_client.client.models.generate_content")
    def test_non_string_system_instruction_rejected(self, mock_generate):
        with self.assertRaises(ValueError):
            generate_response("Hello", system_instruction=None)

        mock_generate.assert_not_called()

    @patch("gemini_client.client.models.generate_content")
    def test_system_instruction_exceeding_limit_rejected(
        self, mock_generate
    ):
        with self.assertRaises(ValueError):
            generate_response(
                "Hello",
                system_instruction="A" * 5001
            )

        mock_generate.assert_not_called()

    @patch("gemini_client.client.models.generate_content")
    def test_whitespace_is_trimmed(self, mock_generate):
        mock_generate.return_value = Mock(text="  Hello from Gemini!  ")

        result = generate_response("  Hello  ")

        self.assertEqual(result, "Hello from Gemini!")

        called_prompt = mock_generate.call_args.kwargs["contents"]
        self.assertEqual(called_prompt, "Hello")


if __name__ == "__main__":
    unittest.main(verbosity=2)
