use sdk::notification::{NotificationPriority, Notifier};

fn main() {
    let url = String::from("http://localhost:8080");
    let token = String::from("tk_81yhzqvf7f44kyflljn8xfey31du3");

    let notifier = Notifier::new(url, token, None);

    let result = notifier.send(
        "Titulo prueba",
        "mensaje prueba",
        NotificationPriority::Normal,
    );

    println!("Notification sent: {result}")
}
