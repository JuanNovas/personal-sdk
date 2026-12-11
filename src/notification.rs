use reqwest::blocking::Client;
use std::time::Duration;

pub struct Notifier {
    topic: String,
    token: String,
    ntfy_url: String,
    http_client: Client,
}

impl Notifier {
    pub fn new(ntfy_url: String, token: String, topic: Option<String>) -> Self {
        let topic = topic.unwrap_or_else(|| String::from("personal-notifications"));

        Self {
            topic,
            ntfy_url,
            token,
            http_client: Client::new(),
        }
    }

    pub fn send(&self, title: &str, message: &str, priority: NotificationPriority) -> bool {
        self.http_client
            .post(&self.ntfy_url)
            .bearer_auth(&self.token)
            .json(&serde_json::json!({
                "topic": self.topic,
                "title": title,
                "message": message,
                "priority": priority.as_ntfy_priority(),
            }))
            .timeout(Duration::from_secs(10))
            .send()
            .is_ok_and(|response| response.status().is_success())
    }
}

pub enum NotificationPriority {
    Low,
    Normal,
    High,
    Critical,
}

impl NotificationPriority {
    fn as_ntfy_priority(&self) -> u8 {
        match self {
            Self::Low => 2,
            Self::Normal => 3,
            Self::High => 4,
            Self::Critical => 5,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mockito::{Matcher, Server};
    use serde_json::json;

    #[test]
    fn test_new_notifier() {
        let url = "http://ntfy";
        let token = "asfwnosfasifmasnfisnfiafnoasif";
        let notifier = Notifier::new(String::from(url), String::from(token), None);

        assert_eq!(notifier.topic, "personal-notifications");
        assert_eq!(notifier.ntfy_url, url);
        assert_eq!(notifier.token, token);
    }

    #[test]
    fn test_new_notifier_change_topic() {
        let url = "http://ntfy";
        let topic = "new-topic";

        let notifier = Notifier::new(
            String::from(url),
            String::from("token"),
            Some(String::from(topic)),
        );

        assert_eq!(notifier.topic, topic);
    }

    #[test]
    fn test_send_success() {
        let title = "title";
        let message = "message";

        let mut server = Server::new();

        let mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({
                "topic": "personal-notifications",
                "title": title,
                "message": message,
            })))
            .with_status(200)
            .create();

        let notifier = Notifier::new(server.url(), String::from("token"), None);

        assert!(notifier.send(title, message, NotificationPriority::Normal));

        mock.assert();
    }

    #[test]
    fn test_send_success_with_changed_topic() {
        let topic = "new-topic";

        let mut server = Server::new();

        let mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({
                "topic": topic
            })))
            .with_status(200)
            .create();

        let notifier = Notifier::new(
            server.url(),
            String::from("token"),
            Some(String::from(topic)),
        );

        assert!(notifier.send("title", "message", NotificationPriority::Normal));

        mock.assert();
    }

    #[test]
    fn test_send_priority_mapping() {
        let mut server = Server::new();

        let cases = [
            (NotificationPriority::Low, 2),
            (NotificationPriority::Normal, 3),
            (NotificationPriority::High, 4),
            (NotificationPriority::Critical, 5),
        ];

        for (severity, expected_priority) in cases {
            let mock = server
                .mock("POST", "/")
                .match_body(Matcher::PartialJson(json!({
                    "topic": "personal-notifications",
                    "priority": expected_priority,
                })))
                .with_status(200)
                .create();

            let notifier = Notifier::new(server.url(), String::from("token"), None);

            assert!(notifier.send("title", "message", severity));

            mock.assert();
        }
    }

    #[test]
    fn test_send_fails() {
        let mut server = Server::new();

        let mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({
                "topic": "personal-notifications"
            })))
            .with_status(500)
            .create();

        let notifier = Notifier::new(server.url(), String::from("token"), None);

        assert!(!notifier.send("title", "body", NotificationPriority::Normal));

        mock.assert();
    }

    #[test]
    fn test_send_auth() {
        let token = "asfwnosfasifmasnfisnfiafnoasif";
        let mut server = Server::new();

        let mock = server
            .mock("POST", "/")
            .match_header("Authorization", format!("Bearer {token}").as_str())
            .match_body(Matcher::PartialJson(json!({
                "topic": "personal-notifications"
            })))
            .with_status(200)
            .create();

        let notifier = Notifier::new(server.url(), String::from(token), None);

        assert!(notifier.send("title", "body", NotificationPriority::Normal));

        mock.assert();
    }
}
