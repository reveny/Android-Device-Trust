package com.reveny.devicecheck;

import android.hardware.Sensor;

import androidx.test.ext.junit.runners.AndroidJUnit4;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

@RunWith(AndroidJUnit4.class)
public class SensorReportTest {
    @Test
    public void extraSensorSamplesOnlyChangeBehaviorReport() {
        byte[][] legacySamples = capture(3);
        byte[][] oneSecondSamples = capture(50);

        assertEquals(2, oneSecondSamples.length);
        assertArrayEquals(legacySamples[0], oneSecondSamples[0]);
        assertTrue(new String(oneSecondSamples[1], StandardCharsets.UTF_8)
                .startsWith("behavior_stats_v2|1|50|"));
    }

    private static byte[][] capture(int sampleCount) {
        long handle = Native.beginSensorCapture();
        for (int sample = 0; sample < sampleCount; sample++) {
            long timestamp = sample * 20_000_000L;
            Native.pushSensorEvent(handle, Sensor.TYPE_ACCELEROMETER, timestamp,
                    new float[]{sample, 0, 0});
        }
        return Native.finishSensorCapture(handle);
    }
}
