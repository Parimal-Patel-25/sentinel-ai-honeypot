
import feedparser


# BBC News RSS feed
NEWS_FEEDS = {
    "Top Stories": "https://feeds.bbci.co.uk/news/rss.xml",
    "Technology": "https://feeds.bbci.co.uk/news/technology/rss.xml",
    "Science": "https://feeds.bbci.co.uk/news/science_and_environment/rss.xml",
    "Business": "https://feeds.bbci.co.uk/news/business/rss.xml"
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
