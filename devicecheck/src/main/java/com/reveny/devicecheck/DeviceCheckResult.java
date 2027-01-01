package com.reveny.devicecheck;

import org.json.JSONObject;

public final class DeviceCheckResult {
    private final String displayNonce;
    private final String displayDeviceId;
    private final String displayClusterId;
    private final String environmentStatus;
    private final String environmentTitle;
    private final String environmentMessage;
    private final boolean knownDevice;

    DeviceCheckResult(JSONObject json) {
        JSONObject displayIdentity = json.optJSONObject("display_identity");
        displayNonce = value(displayIdentity, "nonce");
        displayDeviceId = value(displayIdentity, "device_id");
        displayClusterId = value(displayIdentity, "cluster_id");

        JSONObject environment = json.optJSONObject("environment");
        String status = value(environment, "status");
        boolean recognized = status.equals("normal") || status.equals("emulator") || status.equals("modified_environment")
                || status.equals("abnormal") || status.equals("unverified") || status.equals("unknown");
        String title = value(environment, "title");
        String message = value(environment, "message");
        boolean complete = recognized && !title.isEmpty() && !message.isEmpty();
        environmentStatus = complete ? status : "unknown";
        environmentTitle = complete ? title : "Device check incomplete";
        environmentMessage = complete ? message : "The server did not return a complete verification result.";

        JSONObject recognition = json.optJSONObject("recognition");
        knownDevice = recognition != null && recognition.optBoolean("known_device", false);
    }

    public String getDisplayNonce() {
        return displayNonce;
    }

    public String getDisplayDeviceId() {
        return displayDeviceId;
    }

    public String getDisplayClusterId() {
        return displayClusterId;
    }

    public String getEnvironmentStatus() {
        return environmentStatus;
    }

    public String getEnvironmentTitle() {
        return environmentTitle;
    }

    public String getEnvironmentMessage() {
        return environmentMessage;
    }

    public boolean isKnownDevice() {
        return knownDevice;
    }

    private static String value(JSONObject json, String name) {
        if (json == null || json.isNull(name)) return "";
        return json.optString(name, "");
    }

}
