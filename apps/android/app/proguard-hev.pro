# Keep Hev Socks5 Tunnel JNI binding class and native methods (PR-03 stage B).
# Add this file to release proguardFiles(...) in build.gradle.kts, or copy the rule into proguard-rules.pro.
-keep class hev.htproxy.TProxyService { *; }
