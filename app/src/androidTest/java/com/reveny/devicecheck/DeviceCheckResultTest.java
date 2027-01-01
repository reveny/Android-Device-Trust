package com.reveny.devicecheck;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class DeviceCheckResultTest {
    @Test public void missingEnvironmentIsUnknown() throws Exception {
        assertEquals("unknown", new DeviceCheckResult(new JSONObject()).getEnvironmentStatus());
    }
    @Test public void partialNormalResponseIsUnknown() throws Exception {
        JSONObject json = new JSONObject().put("environment",new JSONObject().put("status","normal"));
        assertEquals("unknown",new DeviceCheckResult(json).getEnvironmentStatus());
    }
    @Test public void completeVerificationResponsePassesThrough() throws Exception {
        JSONObject json = new JSONObject().put("environment",new JSONObject().put("status","unverified").put("title","Device not verified").put("message","Untrusted root"));
        assertEquals("unverified",new DeviceCheckResult(json).getEnvironmentStatus());
    }
}
