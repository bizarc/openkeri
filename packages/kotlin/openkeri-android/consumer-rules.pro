# JNA finds these by their names, so a shrinker must leave them.
-keep class com.sun.jna.** { *; }
-keep interface io.github.bizarc.openkeri.Library { *; }
-dontwarn java.awt.**
