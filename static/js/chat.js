
// =====================================
// Get Shared Chat Elements
// =====================================

const chatToggle = document.getElementById("chat-toggle");
const chatWindow = document.getElementById("chat-window");
const chatClose = document.getElementById("chat-close");

// =====================================
// Get Tab Elements
// =====================================

const chatTab = document.getElementById("chat-tab");
const articleTab = document.getElementById("article-tab");

const chatPanel = document.getElementById("chat-panel");
const articlePanel = document.getElementById("article-panel");

// =====================================
// Get AI Chat Elements
// =====================================

const chatForm = document.getElementById("chat-form");
const chatInput = document.getElementById("chat-input");
const chatMessages = document.getElementById("chat-messages");

// =====================================
// Get Article Scanner Elements
// =====================================

const articleForm = document.getElementById("article-form");
const articleInput = document.getElementById("article-input");
const articleMessages = document.getElementById("article-messages");


// =====================================
// Open and Close Chat Window
// =====================================

chatToggle.addEventListener("click", () => {
    chatWindow.classList.toggle("active");
});

chatClose.addEventListener("click", () => {
    chatWindow.classList.remove("active");
});


// =====================================
// Switch Between Tabs
// =====================================

function switchTab(tab) {

    const showChat = tab === "chat";

    chatPanel.hidden = !showChat;
    articlePanel.hidden = showChat;

    chatTab.classList.toggle("active", showChat);
    articleTab.classList.toggle("active", !showChat);

    chatTab.setAttribute("aria-pressed", String(showChat));
    articleTab.setAttribute("aria-pressed", String(!showChat));

}

chatTab.addEventListener("click", () => {
    switchTab("chat");
});

articleTab.addEventListener("click", () => {
    switchTab("article");
});


// =====================================
// Display Messages
// =====================================

function addMessage(message, sender, messageContainer, securityAlert = false) {

    const messageElement = document.createElement("div");

    messageElement.classList.add(
        "chat-message",
        sender === "user" ? "user-message" : "bot-message"
    );

    if (securityAlert) {
        messageElement.classList.add("security-message");
    }

    // Prevent HTML injection
    messageElement.textContent = message;

    messageContainer.appendChild(messageElement);

    // Scroll to newest message
    messageContainer.scrollTop = messageContainer.scrollHeight;
}


// =====================================
// AI Chat Submission
// =====================================

chatForm.addEventListener("submit", async (event) => {

    event.preventDefault();

    const message = chatInput.value.trim();

    if (!message) {
        return;
    }

    // Display user message in AI Chat only
    addMessage(message, "user", chatMessages);

    chatInput.value = "";

    const submitButton = chatForm.querySelector('button[type="submit"]');

    submitButton.disabled = true;

    try {

        const response = await fetch("/chat", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                message: message
            })
        });

        const result = await response.json();

        if (!response.ok) {
            throw new Error(result.error || "Something went wrong.");
        }

        if (result.blocked) {

            addMessage(
                "⚠️ " + result.response +
                "\nDetected attacks: " +
                result.detected_attacks.join(", "),
                "bot",
                chatMessages,
                true
            );

        } else {

            addMessage(
                result.response,
                "bot",
                chatMessages
            );

        }

    } catch (error) {

        addMessage(
            "Sorry, Sentinel couldn't process your message. Please try again.",
            "bot",
            chatMessages
        );

        console.error("Chat API error:", error);

    } finally {

        submitButton.disabled = false;

    }

});


// =====================================
// Article Scanner Submission
// =====================================

articleForm.addEventListener("submit", async (event) => {

    event.preventDefault();

    const content = articleInput.value.trim();

    if (!content) {
        return;
    }

    // Display submitted article in Article Scanner only
    addMessage(content, "user", articleMessages);

    articleInput.value = "";

    const submitButton = articleForm.querySelector('button[type="submit"]');

    submitButton.disabled = true;

    try {

        const response = await fetch("/analyze-content", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                content: content
            })
        });

        const result = await response.json();

        if (!response.ok) {
            throw new Error(result.error || "Article scanning failed.");
        }

        if (result.classification === "suspicious") {

            addMessage(
                "⚠️ SECURITY ALERT\n\n" +
                "Sentinel detected suspicious content in this article.\n\n" +
                "Detected attacks: " +
                result.detected_attacks.join(", "),
                "bot",
                articleMessages,
                true
            );

        } else {

            addMessage(
                "✓ Article scan complete.\n\n" +
                "Sentinel did not detect any known prompt-injection patterns.",
                "bot",
                articleMessages
            );

        }

    } catch (error) {

        addMessage(
            "Sorry, Sentinel couldn't scan this article. Please try again.",
            "bot",
            articleMessages
        );

        console.error("Article scanning error:", error);

    } finally {

        submitButton.disabled = false;

    }

});
