package tech.bogomolov.incomingsmsgateway.SSLSocketFactory;

import android.annotation.SuppressLint;
import android.net.SSLCertificateSocketFactory;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.security.KeyManagementException;
import java.security.NoSuchAlgorithmException;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

public class TLSSocketFactory extends SSLSocketFactory {

    private final SSLSocketFactory factory;

    @SuppressLint("SSLCertificateSocketFactoryGetInsecure")
    public TLSSocketFactory(boolean ignoreSsl) throws KeyManagementException, NoSuchAlgorithmException {
        if (ignoreSsl) {
            factory = SSLCertificateSocketFactory.getInsecure(0, null);
        } else {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, null, null);
            factory = context.getSocketFactory();
        }
    }

    @Override
    public String[] getDefaultCipherSuites() {
        return factory.getDefaultCipherSuites();
    }

    @Override
    public String[] getSupportedCipherSuites() {
        return factory.getSupportedCipherSuites();
    }

    @Override
    public Socket createSocket() throws IOException {
        return enableTLSOnSocket(factory.createSocket());
    }

    @Override
    public Socket createSocket(Socket s, String host, int port, boolean autoClose) throws IOException {
        return enableTLSOnSocket(factory.createSocket(s, host, port, autoClose));
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException {
        return enableTLSOnSocket(factory.createSocket(host, port));
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException {
        return enableTLSOnSocket(factory.createSocket(host, port, localHost, localPort));
    }

    @Override
    public Socket createSocket(InetAddress host, int port) throws IOException {
        return enableTLSOnSocket(factory.createSocket(host, port));
    }

    @Override
    public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort) throws IOException {
        return enableTLSOnSocket(factory.createSocket(address, port, localAddress, localPort));
    }

    // Enable TLS 1.2 and 1.3 only. The old code enabled every supported protocol,
    // which on older devices re-enabled SSLv3/TLS 1.0/1.1. TLS 1.2 is supported
    // from API 16 but off by default before API 20, so it is still switched on
    // explicitly here. On devices with neither (API 14-15) the socket keeps its
    // defaults rather than failing outright.
    private Socket enableTLSOnSocket(Socket socket) {
        if (socket instanceof SSLSocket) {
            String[] modern = modernProtocols(((SSLSocket) socket).getSupportedProtocols());
            if (modern.length > 0) {
                ((SSLSocket) socket).setEnabledProtocols(modern);
            }
        }
        return socket;
    }

    public static String[] modernProtocols(String[] supported) {
        java.util.List<String> result = new java.util.ArrayList<>();
        for (String protocol : supported) {
            if ("TLSv1.2".equals(protocol) || "TLSv1.3".equals(protocol)) {
                result.add(protocol);
            }
        }
        return result.toArray(new String[0]);
    }
}
