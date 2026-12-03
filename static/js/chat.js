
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

    // Use textContent to prevent submitted text from being treated as HTML
    messageElement.textContent = message;

    chatMessages.appendChild(messageElement);

    // Scroll to the newest message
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

    // Display the user's message
    addMessage(message, "user");

    // Clear the input
    chatInput.value = "";

    try {

        // Send the message to our Flask API
        const response = await fetch("/analyze", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                prompt: message
            })
        });

        // Convert the API response into JavaScript data
        const result = await response.json();

        // Handle an API error
        if (!response.ok) {
            throw new Error(result.error || "Something went wrong.");
        }

        // Display the detector's result
        if (result.classification === "suspicious") {

            addMessage(
                "⚠️ Suspicious activity detected. Categories: " +
                result.detected_attacks.join(", "),
                "bot"
            );

        } else {

            addMessage(
                "Your message was analyzed successfully. No known prompt-injection patterns were detected.",
                "bot"
            );

        }

    } catch (error) {

        // Display an error if the API cannot be reached
        addMessage(
            "Sorry, I couldn't connect to Sentinel's analysis service. Please try again.",
            "bot"
        );

        console.error("Chat API error:", error);

    }

});
