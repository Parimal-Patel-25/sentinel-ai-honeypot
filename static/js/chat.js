
// Get the chat elements
const chatToggle = document.getElementById("chat-toggle");
const chatWindow = document.getElementById("chat-window");
const chatClose = document.getElementById("chat-close");
const chatForm = document.getElementById("chat-form");
const chatInput = document.getElementById("chat-input");
const chatMessages = document.getElementById("chat-messages");


// Open and close the chat window
chatToggle.addEventListener("click", () => {
    chatWindow.classList.toggle("active");
});


// Close the chat window
chatClose.addEventListener("click", () => {
    chatWindow.classList.remove("active");
});


// Display a message in the chat window
function addMessage(message, sender) {

    const messageElement = document.createElement("div");

    messageElement.classList.add(
        "chat-message",
        sender === "user" ? "user-message" : "bot-message"
    );

    // Use textContent to prevent HTML injection
    messageElement.textContent = message;

    chatMessages.appendChild(messageElement);

    // Scroll to newest message
    chatMessages.scrollTop = chatMessages.scrollHeight;
}


// Handle message submission
chatForm.addEventListener("submit", async (event) => {

    event.preventDefault();

    const message = chatInput.value.trim();

    // Ignore empty messages
    if (!message) {
        return;
    }

    // Display user's message
    addMessage(message, "user");

    // Clear input
    chatInput.value = "";

    // Prevent duplicate submissions while waiting
    const submitButton = chatForm.querySelector('button[type="submit"]');

    if (submitButton) {
        submitButton.disabled = true;
    }

    try {

        // Send message to Gemini-powered Flask endpoint
        const response = await fetch("/chat", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                message: message
            })
        });

        // Convert response to JavaScript data
        const result = await response.json();

        // Handle API errors
        if (!response.ok) {
            throw new Error(result.error || "Something went wrong.");
        }

        // Display blocked message
        if (result.blocked) {

            addMessage(
                "⚠️ " + result.response +
                "\nDetected attacks: " +
                result.detected_attacks.join(", "),
                "bot"
            );

        } else {

            // Display Gemini's actual response
            addMessage(result.response, "bot");

        }

    } catch (error) {

        addMessage(
            "Sorry, Sentinel couldn't process your message. Please try again.",
            "bot"
        );

        console.error("Chat API error:", error);

    } finally {

        // Re-enable submission
        if (submitButton) {
            submitButton.disabled = false;
        }

    }

});
