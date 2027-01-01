# Android-Device-Trust

[![Stars](https://img.shields.io/github/stars/reveny/Android-Device-Trust?label=Stars)](https://github.com/reveny)
[![Release](https://img.shields.io/github/v/release/reveny/Android-Device-Trust?label=Release&logo=github)](https://github.com/reveny/Android-Device-Trust/releases/latest)
[![Download](https://img.shields.io/github/downloads/reveny/Android-Device-Trust/total?label=Downloads&logo=github)](https://github.com/reveny/Android-Device-Trust/releases/)
[![Channel](https://img.shields.io/badge/Telegram-Channel-blue.svg?logo=telegram)](https://t.me/rootdetector)

Android-Device-Trust was mainly built as an emulator and modified device detector based on my two blog posts, [Catching Fraud on Android with Machine Learning](https://reveny.me/posts/catching-fraud-on-android-with-machine-learning/) and [Detecting Android Emulators the Right Way](https://reveny.me/posts/detecting-android-emulators-the-right-way/).

It works by collecting device trust signals, sending them to a backend for server side validation, and returning a device status.

This is similar to what social media and many other apps use. It combines device signals and various fingerprints to determine whether a device is clean or whether it has been involved in repeated fraud.

## Features
- Server-side device trust evaluation
- Remote key attestation
- App package and signing certificate validation
- Emulator and modified environment checks
- Device recognition across app launches
- Minimal Material Design 3 demo UI

## Installation
1. Go to the [Releases](https://github.com/reveny/Android-Device-Trust/releases) tab to download the latest version.

## Privacy & Data Collection Notice

Android-Device-Trust is a device fingerprinting and attestation demo, collecting device signals is its entire purpose. Running a check sends device properties, integrity signals, and derived fingerprints to a demo backend operated by me. See the full [Privacy Policy](https://github.com/reveny/Android-Device-Trust/blob/main/PRIVACY.md) for details.

On the first launch, the app asks for your agreement before any data is sent. If you do not want your device fingerprinted, do not install or run this app.

This is a demo and research project: no warranty, no SLA, not for production use. If you redistribute the APK or deploy this code on your own backend, you are responsible for your own privacy compliance. This policy covers only the demo operated by me.

Questions or data requests: contact@reveny.me

## Contact
For any questions, collaboration requests, or updates, feel free to reach out via:

Telegram Channel: [https://t.me/reveny1](https://t.me/reveny1) <br>
Telegram Contact: [https://t.me/revenyy](https://t.me/revenyy) <br>
Website: [https://reveny.me](https://reveny.me) <br>
Email: [contact@reveny.me](mailto:contact@reveny.me) <br>

## Support Me
If you'd like to, you can support me on [Patreon](https://www.patreon.com/c/Reveny) or on my [Website](https://reveny.me/donate.html)

## Preview
<img src="https://github.com/reveny/Android-Device-Trust/blob/main/art/preview.png" width="350">