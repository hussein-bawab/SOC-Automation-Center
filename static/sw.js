// 1. RECEIVE A NEW PUSH NOTIFICATION
self.addEventListener("push", function (event) {
    console.log("SOC PUSH EVENT RECEIVED");

    let data = {};

    // 2. READ THE NOTIFICATION MESSAGE
    if (event.data) {
        try {
            data = event.data.json();
        } catch (error) {
            data = {
                title: "SOC Alert",
                body: event.data.text()
            };
        }
    }

    // 3. SET THE NOTIFICATION TITLE AND DETAILS
    const title = data.title || "SOC Security Alert";

    const options = {
        body: data.body || "A new security alert requires attention.",
        tag: data.tag || "soc-security-alert",
        data: {
            url: data.url || "/alerts"
        },
        requireInteraction: true
    };

    // 4. DISPLAY THE NOTIFICATION ON THE DEVICE
    event.waitUntil(
        self.registration.showNotification(title, options)
            .then(() => {
                console.log("SOC NOTIFICATION DISPLAYED");
            })
            .catch(error => {
                console.error("SOC NOTIFICATION ERROR:", error);
                throw error;
            })
    );
});

// 5. OPEN THE ALERTS PAGE WHEN THE USER CLICKS THE NOTIFICATION
self.addEventListener("notificationclick", function (event) {
    event.notification.close();

    const targetUrl = event.notification.data?.url || "/alerts";

    // 6. OPEN THE PAGE IN AN EXISTING WINDOW OR A NEW WINDOW
    event.waitUntil(
        clients.matchAll({
            type: "window",
            includeUncontrolled: true
        }).then(function (clientList) {
            for (const client of clientList) {
                if ("focus" in client) {
                    return client.navigate(targetUrl).then(() => client.focus());
                }
            }

            return clients.openWindow(targetUrl);
        })
    );
});