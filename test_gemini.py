
from gemini_client import generate_response


def main():
    prompt = "Explain prompt injection in two simple sentences."

    try:
        answer = generate_response(prompt)

        print("\nGemini response:\n")
        print(answer)

    except Exception as error:
        print("\nGemini connection failed:")
        print(error)


if __name__ == "__main__":
    main()
