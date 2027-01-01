package com.reveny.devicecheck;

import android.content.Context;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.SystemClock;

import java.util.concurrent.TimeUnit;

final class SensorBridge implements SensorEventListener {
    private static final long CAPTURE_DURATION_NS = TimeUnit.SECONDS.toNanos(1);
    private static final int[] SENSOR_TYPES = {
            Sensor.TYPE_ACCELEROMETER,
            Sensor.TYPE_GYROSCOPE_UNCALIBRATED,
            Sensor.TYPE_MAGNETIC_FIELD_UNCALIBRATED,
            Sensor.TYPE_ROTATION_VECTOR,
            Sensor.TYPE_GAME_ROTATION_VECTOR,
            Sensor.TYPE_GYROSCOPE,
            Sensor.TYPE_MAGNETIC_FIELD,
            Sensor.TYPE_PRESSURE
    };

    private final SensorManager sensorManager;
    private final long handle;
    private final long captureDeadlineNs;

    private SensorBridge(SensorManager sensorManager, long handle) {
        this.sensorManager = sensorManager;
        this.handle = handle;
        this.captureDeadlineNs = SystemClock.elapsedRealtimeNanos() + CAPTURE_DURATION_NS;
    }

    static byte[][] collect(Context context) {
        SensorManager sensorManager = (SensorManager) context.getSystemService(Context.SENSOR_SERVICE);
        if (sensorManager == null) return null;

        HandlerThread thread = new HandlerThread("sensor-bridge");
        long handle = Native.beginSensorCapture();
        if (handle == 0L) return null;

        byte[][] reports;
        try {
            thread.start();
            Handler handler = new Handler(thread.getLooper());
            SensorBridge bridge = new SensorBridge(sensorManager, handle);
            try {
                boolean registered = false;
                for (int type : SENSOR_TYPES) {
                    if (SystemClock.elapsedRealtimeNanos() >= bridge.captureDeadlineNs) break;
                    registered |= bridge.register(type, handler);
                }
                long remainingNs = bridge.captureDeadlineNs - SystemClock.elapsedRealtimeNanos();
                if (registered && remainingNs > 0) {
                    SystemClock.sleep(TimeUnit.NANOSECONDS.toMillis(remainingNs));
                }
            } finally {
                sensorManager.unregisterListener(bridge);
            }
        } finally {
            try {
                thread.quit();
            } finally {
                reports = Native.finishSensorCapture(handle);
            }
        }
        return reports;
    }

    private boolean register(int type, Handler handler) {
        Sensor sensor = sensorManager.getDefaultSensor(type);
        return sensor != null && sensorManager.registerListener(this, sensor, SensorManager.SENSOR_DELAY_GAME, handler);
    }

    @Override
    public void onSensorChanged(SensorEvent event) {
        if (SystemClock.elapsedRealtimeNanos() >= captureDeadlineNs) return;
        Native.pushSensorEvent(handle, event.sensor.getType(), event.timestamp, event.values);
    }

    @Override
    public void onAccuracyChanged(Sensor sensor, int accuracy) {
    }
}
