-dontwarn org.slf4j.impl.StaticLoggerBinder

# Keep BouncyCastle JCA/JCE security provider implementations instantiated via reflection
# when "Prefer BouncyCastle to Conscrypt" is enabled in Settings.
-keep class org.bouncycastle.jce.provider.** { *; }
-keep class org.bouncycastle.jcajce.provider.** { *; }

# Ignore missing JNDI classes referenced by BouncyCastle's LDAP CertStore/X509Store classes
-dontwarn javax.naming.**
