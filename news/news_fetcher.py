
import feedparser


# Free news RSS feeds
NEWS_FEEDS = {
    "NPR": "https://feeds.npr.org/1001/rss.xml",
    "AP News": "https://flipboard.com/@associatedpress/top-stories-u7govdf1z.rss",
    "Technology": "https://feeds.arstechnica.com/arstechnica/index"
}


def fetch_news():

    articles = []

    # Visit each news feed
    for category, feed_url in NEWS_FEEDS.items():

        feed = feedparser.parse(feed_url)

        # Extract articles from the feed
        for entry in feed.entries[:5]:

            article = {
                "title": entry.get("title", "Untitled"),
                "summary": entry.get("summary", ""),
                "link": entry.get("link", ""),
                "published": entry.get("published", "Unknown"),
                "category": category
            }

            articles.append(article)

    return articles
