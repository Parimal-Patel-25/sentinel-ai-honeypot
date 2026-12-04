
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
// Get Article Assistant Elements
// =====================================

const articleForm = document.getElementById("article-form");
const articleFile = document.getElementById("article-file");
const articleMessages = document.getElementById("article-messages");


// =====================================
// Article Assistant State
// =====================================

// Holds the extracted article text temporarily in browser memory.
// It is not saved to localStorage or sent to the database.
let articleContext = null;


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

    // Prevent HTML injection.
    messageElement.textContent = message;

    messageContainer.appendChild(messageElement);

    // Scroll to newest message.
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

        addMessage(
            result.response,
            "bot",
            chatMessages
        );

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
// Article Assistant Submission
// =====================================

articleForm.addEventListener("submit", async (event) => {

    event.preventDefault();

    const file = articleFile.files[0];

    if (!file) {
        addMessage(
            "Please select a PDF or DOCX file.",
            "bot",
            articleMessages
        );
        return;
    }

    // Validate file extension.
    const allowedExtensions = [".pdf", ".docx"];
    const fileName = file.name.toLowerCase();

    const validExtension = allowedExtensions.some(
        extension => fileName.endsWith(extension)
    );

    if (!validExtension) {
        addMessage(
            "Only PDF and DOCX files are supported.",
            "bot",
            articleMessages
        );
        return;
    }

    // Validate file size (10 MB).
    const maxFileSize = 10 * 1024 * 1024;

    if (file.size > maxFileSize) {
        addMessage(
            "This file exceeds the 10 MB upload limit.",
            "bot",
            articleMessages
        );
        return;
    }

    addMessage(
        "Uploaded: " + file.name,
        "user",
        articleMessages
    );

    const submitButton = articleForm.querySelector('button[type="submit"]');

    submitButton.disabled = true;
    articleFile.disabled = true;

    try {

        const formData = new FormData();

        formData.append("file", file);

        formData.append(
            "message",
            "Summarize this article and explain its main points."
        );

        const response = await fetch("/article-assistant", {
            method: "POST",
            body: formData
        });

        const result = await response.json();

        if (!response.ok) {
            throw new Error(result.error || "Article processing failed.");
        }

        if (result.blocked) {

            articleContext = null;
            removeFollowupInput();

            addMessage(
                result.response,
                "bot",
                articleMessages
            );

        } else {

            // Keep article context temporarily for follow-up questions.
            articleContext = result.article_context;

            addMessage(
                result.response,
                "bot",
                articleMessages
            );

            addMessage(
                "You can now ask follow-up questions about this article. Upload another document whenever you're ready to start a new article.",
                "bot",
                articleMessages
            );

            // Create the follow-up input immediately after a successful upload.
            createFollowupInput();
        }

        articleFile.value = "";

    } catch (error) {

        addMessage(
            error.message || "Sorry, Sentinel couldn't process this document. Please try again.",
            "bot",
            articleMessages
        );

        console.error("Article Assistant error:", error);

    } finally {

        submitButton.disabled = false;
        articleFile.disabled = false;
    }

});


// =====================================
// Remove Follow-up Input
// =====================================

function removeFollowupInput() {

    const followupForm = document.getElementById("article-followup-form");

    if (followupForm) {
        followupForm.remove();
    }
}


// =====================================
// Article Assistant Follow-up Questions
// =====================================

function createFollowupInput() {

    // Avoid creating duplicate follow-up forms.
    if (document.getElementById("article-followup-form")) {
        return;
    }

    const followupForm = document.createElement("form");

    followupForm.classList.add("chat-input-area");
    followupForm.id = "article-followup-form";

    const followupInput = document.createElement("textarea");

    followupInput.classList.add("chat-input");
    followupInput.id = "article-followup-input";
    followupInput.placeholder = "Ask a question about the article...";
    followupInput.rows = 2;
    followupInput.maxLength = 3000;
    followupInput.required = true;

    const submitButton = document.createElement("button");

    submitButton.classList.add("chat-send");
    submitButton.type = "submit";
    submitButton.textContent = "Ask";

    followupForm.appendChild(followupInput);
    followupForm.appendChild(submitButton);

    articlePanel.appendChild(followupForm);

    followupForm.addEventListener("submit", async (event) => {

        event.preventDefault();

        const message = followupInput.value.trim();

        if (!message || !articleContext) {
            return;
        }

        addMessage(
            message,
            "user",
            articleMessages
        );

        followupInput.value = "";

        submitButton.disabled = true;
        followupInput.disabled = true;

        try {

            const response = await fetch("/article-assistant", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    message: message,
                    article_context: articleContext
                })
            });

            const result = await response.json();

            if (!response.ok) {
                throw new Error(result.error || "Question processing failed.");
            }

            if (result.blocked) {

                articleContext = null;

                addMessage(
                    result.response,
                    "bot",
                    articleMessages
                );

                removeFollowupInput();

            } else {

                addMessage(
                    result.response,
                    "bot",
                    articleMessages
                );
            }

        } catch (error) {

            addMessage(
                error.message || "Sorry, Sentinel couldn't answer that question.",
                "bot",
                articleMessages
            );

            console.error("Article follow-up error:", error);

        } finally {

            // The form may have been removed after a blocked response.
            if (followupForm.isConnected) {
                submitButton.disabled = false;
                followupInput.disabled = false;
            }
        }

    });

}
