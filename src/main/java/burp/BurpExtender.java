// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 Dimitris Vagiakakos @sv1sjp <https://www.tuxhouse.eu>
package burp;

import javax.swing.*;
import java.awt.*;
import java.awt.datatransfer.*;
import java.awt.event.*;
import java.util.*;
import java.util.List;
import java.util.concurrent.ExecutionException;

/**
 * Burp Request Anonymizer 
 *
 * Developed by Dimitris Vagiakakos @sv1sjp - TuxHouse EU
 * https://www.tuxhouse.eu
 *
 *A Burp Suite extension that automatically redacts **PII, credentials, and sensitive identifiers** from HTTP traffic.   
 */
public class BurpExtender implements IBurpExtender, IContextMenuFactory {

    private static final String VERSION       = "1.0.5";
    private static final String EXTENSION_NAME = "Burp Anonymizer";
    private static final String AUTHOR         = "Dimitris Vagiakakos @sv1sjp";
    private static final String ORGANIZATION   = "TuxHouse EU";
    private static final String WEBSITE        = "https://www.tuxhouse.eu";

    private IBurpExtenderCallbacks callbacks;
    private IExtensionHelpers helpers;

    /** Most recent copy job. Only accessed on the Event Dispatch Thread. */
    private SwingWorker<String, Void> currentJob;

    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks callbacks) {
        this.callbacks = callbacks;
        this.helpers = callbacks.getHelpers();
        callbacks.setExtensionName(EXTENSION_NAME);
        callbacks.registerContextMenuFactory(this);
        callbacks.printOutput("==============================================");
        callbacks.printOutput(" " + EXTENSION_NAME);
        callbacks.printOutput(" A Burp Suite extension that automatically redacts PII, credentials, and other sensitive data from HTTP traffic, enabling secure sharing of requests and responses in reports, team reviews, or AI workflows.");
        callbacks.printOutput(" Developed by " + AUTHOR + " - " + ORGANIZATION);
        callbacks.printOutput(" " + ORGANIZATION + ": " + WEBSITE);
        callbacks.printOutput(" License: GPL-3.0-only");
        callbacks.printOutput("==============================================");
        callbacks.printOutput("Loaded successfully. v" + VERSION);
        callbacks.printOutput("Right-click any request --> 'Copy Anonymized Request'");
        callbacks.printOutput("Right-click any request --> 'Copy Anonymized Response'");
        callbacks.printOutput("Right-click any request --> 'Copy Anonymized Request + Response'");
    }

    @Override
    public List<JMenuItem> createMenuItems(IContextMenuInvocation invocation) {
        List<JMenuItem> menuItems = new ArrayList<>();

        byte ctx = invocation.getInvocationContext();
        if (ctx == IContextMenuInvocation.CONTEXT_MESSAGE_EDITOR_REQUEST ||
            ctx == IContextMenuInvocation.CONTEXT_MESSAGE_VIEWER_REQUEST ||
            ctx == IContextMenuInvocation.CONTEXT_PROXY_HISTORY ||
            ctx == IContextMenuInvocation.CONTEXT_TARGET_SITE_MAP_TABLE ||
            ctx == IContextMenuInvocation.CONTEXT_TARGET_SITE_MAP_TREE ||
            ctx == IContextMenuInvocation.CONTEXT_INTRUDER_PAYLOAD_POSITIONS ||
            ctx == IContextMenuInvocation.CONTEXT_INTRUDER_ATTACK_RESULTS ||
            ctx == IContextMenuInvocation.CONTEXT_SEARCH_RESULTS) {

            JMenuItem item = new JMenuItem("Copy Anonymized Request");
            item.addActionListener(e -> {
                IHttpRequestResponse[] messages = invocation.getSelectedMessages();
                if (messages != null && messages.length > 0) {
                    IHttpRequestResponse message = messages[0];
                    anonymizeAndCopy("request", () -> buildAnonymizedRequest(message));
                }
            });
            menuItems.add(item);

            JMenuItem itemResponse = new JMenuItem("Copy Anonymized Response");
            itemResponse.addActionListener(e -> {
                IHttpRequestResponse[] messages = invocation.getSelectedMessages();
                if (messages != null && messages.length > 0) {
                    IHttpRequestResponse message = messages[0];
                    anonymizeAndCopy("response", () -> buildAnonymizedResponse(message));
                }
            });
            menuItems.add(itemResponse);

            JMenuItem itemBoth = new JMenuItem("Copy Anonymized Request + Response");
            itemBoth.addActionListener(e -> {
                IHttpRequestResponse[] messages = invocation.getSelectedMessages();
                if (messages != null && messages.length > 0) {
                    IHttpRequestResponse message = messages[0];
                    anonymizeAndCopy("request+response", () -> buildAnonymizedBoth(message));
                }
            });
            menuItems.add(itemBoth);
        }

        return menuItems;
    }

    @FunctionalInterface
    private interface AnonymizationTask {
        /** Returns the text to copy, or null if there was nothing to anonymize. */
        String run();
    }

    /**
     * Runs the anonymization pipeline on a background thread so Burp's UI stays
     * responsive, then updates the clipboard on the Event Dispatch Thread.
     * Must be called on the Event Dispatch Thread.
     */
    private void anonymizeAndCopy(String label, AnonymizationTask task) {
        SwingWorker<String, Void> job = new SwingWorker<String, Void>() {
            @Override
            protected String doInBackground() {
                return task.run();
            }

            @Override
            protected void done() {
                // A newer copy action supersedes this one: never let a slow, older
                // job overwrite the clipboard with a stale result.
                if (currentJob != this) {
                    return;
                }
                currentJob = null;

                try {
                    String result = get();
                    if (result != null) {
                        copyToClipboard(result);
                        callbacks.printOutput("Anonymized " + label + " copied to clipboard (" + result.length() + " chars).");
                    }
                } catch (ExecutionException ex) {
                    reportError(label, ex.getCause());
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                } catch (RuntimeException ex) {
                    // e.g. IllegalStateException when the system clipboard is unavailable
                    reportError(label, ex);
                }
            }
        };
        currentJob = job;
        callbacks.printOutput("Anonymizing " + label + "...");
        job.execute();
    }

    private void reportError(String label, Throwable error) {
        callbacks.printError("Error anonymizing " + label + ": " + error);
        error.printStackTrace(new java.io.PrintStream(callbacks.getStderr(), true));
    }

    private RequestAnonymizer createAnonymizer(IHttpRequestResponse messageInfo) {
        IHttpService service = messageInfo.getHttpService();
        String originalHost = service != null ? service.getHost() : "unknown";
        int port = service != null ? service.getPort() : 443;
        String protocol = service != null ? service.getProtocol() : "https";
        return new RequestAnonymizer(helpers, originalHost, port, protocol);
    }

    // The build* methods below run on a background thread and must not touch Swing or the clipboard.

    private String buildAnonymizedRequest(IHttpRequestResponse messageInfo) {
        byte[] request = messageInfo.getRequest();
        if (request == null) {
            callbacks.printError("No request data available.");
            return null;
        }
        return "REQUEST\n------------\n" + createAnonymizer(messageInfo).anonymizeRequest(request);
    }

    private String buildAnonymizedResponse(IHttpRequestResponse messageInfo) {
        byte[] response = messageInfo.getResponse();
        if (response == null) {
            callbacks.printError("No response data available.");
            return null;
        }
        return "RESPONSE\n------------\n" + createAnonymizer(messageInfo).anonymizeResponse(response);
    }

    private String buildAnonymizedBoth(IHttpRequestResponse messageInfo) {
        byte[] request = messageInfo.getRequest();
        if (request == null) {
            callbacks.printError("No request data available.");
            return null;
        }

        // Same anonymizer for both, so placeholders stay consistent across request and response
        RequestAnonymizer anonymizer = createAnonymizer(messageInfo);
        StringBuilder sb = new StringBuilder();
        sb.append("REQUEST\n--------------\n");
        sb.append(anonymizer.anonymizeRequest(request));

        byte[] response = messageInfo.getResponse();
        if (response != null) {
            sb.append("\n\n\nRESPONSE\n--------------\n");
            sb.append(anonymizer.anonymizeResponse(response));
        }
        return sb.toString();
    }

    private void copyToClipboard(String text) {
        StringSelection selection = new StringSelection(text);
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(selection, selection);
    }
}
