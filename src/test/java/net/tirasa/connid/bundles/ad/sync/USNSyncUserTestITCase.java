/**
 * Copyright (C) 2011 ConnId (connid-dev@googlegroups.com)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *         http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package net.tirasa.connid.bundles.ad.sync;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.naming.NamingException;
import javax.naming.directory.Attributes;
import javax.naming.directory.BasicAttribute;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.ModificationItem;
import javax.naming.ldap.LdapContext;
import net.tirasa.connid.bundles.ad.ADConfiguration;
import net.tirasa.connid.bundles.ad.ADConnection;
import net.tirasa.connid.bundles.ad.ADConnector;
import net.tirasa.connid.bundles.ad.AbstractTest;
import net.tirasa.connid.bundles.ad.TestUtil;
import net.tirasa.connid.bundles.ad.util.DirSyncUtils;
import org.identityconnectors.framework.api.APIConfiguration;
import org.identityconnectors.framework.api.ConnectorFacade;
import org.identityconnectors.framework.api.ConnectorFacadeFactory;
import org.identityconnectors.framework.common.objects.Attribute;
import org.identityconnectors.framework.common.objects.AttributeBuilder;
import org.identityconnectors.framework.common.objects.ConnectorObject;
import org.identityconnectors.framework.common.objects.ObjectClass;
import org.identityconnectors.framework.common.objects.OperationOptionsBuilder;
import org.identityconnectors.framework.common.objects.ResultsHandler;
import org.identityconnectors.framework.common.objects.SyncDelta;
import org.identityconnectors.framework.common.objects.SyncToken;
import org.identityconnectors.framework.common.objects.Uid;
import org.identityconnectors.test.common.TestHelpers;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

public class USNSyncUserTestITCase extends AbstractTest {

    protected static TestUtil UTIL;

    @BeforeAll
    public static void init() {
        AbstractTest.usnSyncInit();
        UTIL = new TestUtil(CONNECTOR, CONF, ObjectClass.ACCOUNT);
        AbstractTest.baseSetup(UTIL);
    }

    @AfterAll
    public static void cleanup() {
        AbstractTest.cleanup(UTIL);
    }

    @Test
    public void syncFromTheBeginningWithNullToken() {
        // ----------------------------------
        // Handler specification
        // ----------------------------------
        final TestSyncResultsHandler handler = new TestSyncResultsHandler();
        // ----------------------------------

        // Ask just for sAMAccountName
        final OperationOptionsBuilder oob = new OperationOptionsBuilder();
        oob.setAttributesToGet(Arrays.asList(new String[] {
            "sAMAccountName", "givenName", "memberOf", ADConfiguration.UCCP_FLAG }));

        SyncToken previous = CONNECTOR.sync(ObjectClass.ACCOUNT, null, handler, oob.build());

        assertNotNull(previous);

        SyncToken newly = CONNECTOR.sync(ObjectClass.ACCOUNT, previous, handler, oob.build());
        assertNotNull(newly);

        assertEquals(previous.getValue().toString(), newly.getValue().toString());
    }

    @Test
    public void sync() {
        // We need to have several operation in the right sequence in order
        // to verify synchronization ...

        // ----------------------------------
        // Handler specification
        // ----------------------------------
        final TestSyncResultsHandler handler = new TestSyncResultsHandler();
        // ----------------------------------

        // Ask just for sAMAccountName
        final OperationOptionsBuilder oob = new OperationOptionsBuilder();
        oob.setAttributesToGet(Arrays.asList(new String[] {
            "sAMAccountName", "givenName", "memberOf", ADConfiguration.UCCP_FLAG }));

        SyncToken latestSyncTokenForUser = CONNECTOR.getLatestSyncToken(ObjectClass.ACCOUNT);
        SyncToken latestSyncTokenForGroup = CONNECTOR.getLatestSyncToken(ObjectClass.GROUP);

        CONNECTOR.sync(ObjectClass.ACCOUNT, latestSyncTokenForUser, handler, oob.build());

        assertTrue(handler.getDeleted().isEmpty());
        assertTrue(handler.getUpdated().isEmpty());

        handler.clear();

        CONNECTOR.sync(ObjectClass.GROUP, latestSyncTokenForGroup, handler, oob.build());
        assertTrue(handler.getDeleted().isEmpty());
        assertTrue(handler.getUpdated().isEmpty());

        handler.clear();

        final Map.Entry<String, String> ids11 = UTIL.getEntryIDs("11");
        final Map.Entry<String, String> ids12 = UTIL.getEntryIDs("12");

        Uid uid11 = null;
        Uid uid12 = null;

        try {
            // ----------------------------------
            // check sync with new user (token updated)
            // ----------------------------------
            // user added sync
            uid11 = CONNECTOR.create(ObjectClass.ACCOUNT, UTIL.getSimpleProfile(ids11), null);

            CONNECTOR.sync(ObjectClass.ACCOUNT, latestSyncTokenForUser, handler, oob.build());
            latestSyncTokenForUser = handler.getLatestReceivedToken();
            assertTrue(handler.getDeleted().isEmpty());
            assertFalse(handler.getUpdated().isEmpty());

            Boolean sddl = null;

            for (SyncDelta usr : handler.getUpdated()) {
                final ConnectorObject obj = usr.getObject();
                assertEquals(ids11.getValue(), obj.getUid().getUidValue());

                // chek for returned attributes
                assertNotNull(obj.getAttributeByName("sAMAccountName"));
                assertNotNull(obj.getAttributeByName("givenName"));
                assertNotNull(obj.getAttributeByName("__NAME__"));
                assertNotNull(obj.getAttributeByName("__UID__"));
                assertNotNull(obj.getAttributeByName("memberOf"));

                // Check for AD-23
                if (obj.getAttributeByName(ADConfiguration.UCCP_FLAG) != null) {
                    sddl = Boolean.class.cast(obj.getAttributeByName(ADConfiguration.UCCP_FLAG).getValue().get(0));
                    assertFalse(sddl);
                }
            }

            assertNotNull(sddl);

            handler.clear();

            // check with updated token and without any modification
            CONNECTOR.sync(ObjectClass.ACCOUNT, latestSyncTokenForUser, handler, oob.build());
            assertTrue(handler.getDeleted().isEmpty());
            assertTrue(handler.getUpdated().isEmpty());

            handler.clear();

            // the user is created with 2 memberships as per connector configuration
            CONNECTOR.sync(ObjectClass.GROUP, latestSyncTokenForGroup, handler, oob.build());
            latestSyncTokenForGroup = handler.getLatestReceivedToken();

            assertEquals(2, handler.getDeleted().size()); // it is not in filter
            assertTrue(handler.getUpdated().isEmpty());
            // ----------------------------------

            // ----------------------------------
            // check sync with user 'IN' group (token updated)
            // ----------------------------------
            // created a new user without memberships specification
            final ADConfiguration configuration = getSimpleConf(PROP);
            configuration.setSyncStrategy(USNSyncStrategy.class.getName());
            configuration.setBaseContextsToSynchronize("CN=Users," + BASE_CONTEXT);
            configuration.setMemberships(); // to create user without memberships

            if (LOG.isOk()) {
                LOG.ok("\n Configuration: {0}\n Filter: {1}",
                        configuration,
                        DirSyncUtils.createLdapUFilter(configuration));
            }

            final ADConnection connection = new ADConnection(configuration);
            final LdapContext ctx = connection.getInitialContext();

            final Attributes attrs = new BasicAttributes(true);
            attrs.put(new BasicAttribute("cn", ids12.getKey()));
            attrs.put(new BasicAttribute("sn", ids12.getKey()));
            attrs.put(new BasicAttribute("givenName", ids12.getKey()));
            attrs.put(new BasicAttribute("displayName", ids12.getKey()));
            attrs.put(new BasicAttribute("sAMAccountName", ids12.getValue()));
            attrs.put(new BasicAttribute("userPrincipalName", "test@test.org"));
            attrs.put(new BasicAttribute("userPassword", "password"));
            attrs.put(new BasicAttribute("objectClass", "top"));
            attrs.put(new BasicAttribute("objectClass", "person"));
            attrs.put(new BasicAttribute("objectClass", "organizationalPerson"));
            attrs.put(new BasicAttribute("objectClass", "user"));

            try {

                ctx.createSubcontext(
                        "CN=" + ids12.getKey() + ",CN=Users," + configuration.getUserBaseContexts()[0], attrs);
                uid12 = new Uid(ids12.getValue());

            } catch (NamingException e) {
                LOG.error(e, "Error creating user {0}", ids12.getValue());
                assert (false);
            }

            handler.clear();

            CONNECTOR.sync(ObjectClass.ACCOUNT, latestSyncTokenForUser, handler, oob.build());
            assertTrue(handler.getDeleted().isEmpty());
            assertTrue(handler.getUpdated().isEmpty());

            CONNECTOR.sync(ObjectClass.GROUP, latestSyncTokenForGroup, handler, oob.build());
            assertTrue(handler.getDeleted().isEmpty());
            assertTrue(handler.getUpdated().isEmpty());

            ModificationItem[] mod = new ModificationItem[] { new ModificationItem(
                DirContext.ADD_ATTRIBUTE,
                new BasicAttribute("member",
                "CN=" + ids12.getKey() + ",CN=Users," + configuration.getUserBaseContexts()[0]))
            };

            try {
                ctx.modifyAttributes(CONF.getMemberships()[0], mod);
            } catch (NamingException e) {
                LOG.error(e, "Error adding membership to {0}", ids12.getValue());
                assert (false);
            }

            handler.clear();

            CONNECTOR.sync(ObjectClass.ACCOUNT, latestSyncTokenForUser, handler, oob.build());
            latestSyncTokenForUser = handler.getLatestReceivedToken();

            assertTrue(handler.getDeleted().isEmpty());
            assertEquals(1, handler.getUpdated().size());

            handler.clear();

            CONNECTOR.sync(ObjectClass.GROUP, latestSyncTokenForGroup, handler, oob.build());
            latestSyncTokenForGroup = handler.getLatestReceivedToken();

            assertEquals(1, handler.getDeleted().size()); // it is not in filter
            assertTrue(handler.getUpdated().isEmpty());

            mod = new ModificationItem[] { new ModificationItem(
                DirContext.ADD_ATTRIBUTE,
                new BasicAttribute("member",
                "CN=" + ids12.getKey() + ",CN=Users," + configuration.getUserBaseContexts()[0]))
            };

            try {
                ctx.modifyAttributes(CONF.getMemberships()[1], mod);
            } catch (NamingException e) {
                LOG.error(e, "Error adding membership to {0}", ids12.getValue());
                assert (false);
            }

            handler.clear();

            CONNECTOR.sync(ObjectClass.ACCOUNT, latestSyncTokenForUser, handler, oob.build());
            assertTrue(handler.getDeleted().isEmpty());
            assertTrue(handler.getUpdated().isEmpty());

            CONNECTOR.sync(ObjectClass.GROUP, latestSyncTokenForGroup, handler, oob.build());
            latestSyncTokenForGroup = handler.getLatestReceivedToken();

            assertEquals(1, handler.getDeleted().size()); // it is not in filter
            assertTrue(handler.getUpdated().isEmpty());
            // ----------------------------------

            // ----------------------------------
            // check sync with user 'OUT' group (token updated)
            // ----------------------------------
            mod = new ModificationItem[] {
                new ModificationItem(
                DirContext.REMOVE_ATTRIBUTE,
                new BasicAttribute("member",
                "CN=" + ids12.getKey() + ",CN=Users," + configuration.getUserBaseContexts()[0]))
            };

            try {
                ctx.modifyAttributes(CONF.getMemberships()[0], mod);
            } catch (NamingException e) {
                LOG.error(e, "Error removing membership to {0}", ids12.getValue());
                assert (false);
            }

            handler.clear();

            CONF.setRetrieveDeletedUser(true);

            final ConnectorFacadeFactory factory = ConnectorFacadeFactory.getInstance();

            final APIConfiguration impl = TestHelpers.createTestConfiguration(ADConnector.class, CONF);

            final ConnectorFacade newConnector = factory.newInstance(impl);

            newConnector.sync(ObjectClass.ACCOUNT, latestSyncTokenForUser, handler, oob.build());
            assertTrue(handler.getDeleted().isEmpty());
            assertTrue(handler.getUpdated().isEmpty());

            newConnector.sync(ObjectClass.GROUP, latestSyncTokenForGroup, handler, oob.build());
            latestSyncTokenForGroup = handler.getLatestReceivedToken();

            assertEquals(1, handler.getDeleted().size()); // it is not in filter
            assertTrue(handler.getUpdated().isEmpty());

            // add user to a group not involved into the filter
            mod = new ModificationItem[] {
                new ModificationItem(
                DirContext.ADD_ATTRIBUTE,
                new BasicAttribute("member",
                "CN=" + ids12.getKey() + ",CN=Users," + configuration.getUserBaseContexts()[0]))
            };

            try {
                ctx.modifyAttributes("CN=Cert Publishers,CN=Users," + configuration.getUserBaseContexts()[0], mod);
            } catch (NamingException e) {
                LOG.error(e, "Error adding membership to {0}", ids12.getValue());
                assert (false);
            }

            handler.clear();

            newConnector.sync(ObjectClass.GROUP, latestSyncTokenForGroup, handler, oob.build());
            latestSyncTokenForGroup = handler.getLatestReceivedToken();

            assertEquals(1, handler.getDeleted().size()); // it is not in filter
            assertTrue(handler.getUpdated().isEmpty());

            handler.clear();

            newConnector.sync(ObjectClass.ACCOUNT, latestSyncTokenForUser, handler, oob.build());
            assertTrue(handler.getDeleted().isEmpty());
            assertTrue(handler.getUpdated().isEmpty());

            mod = new ModificationItem[] {
                new ModificationItem(
                DirContext.REMOVE_ATTRIBUTE,
                new BasicAttribute("member",
                "CN=" + ids12.getKey() + ",CN=Users," + configuration.getUserBaseContexts()[0]))
            };

            try {
                ctx.modifyAttributes(CONF.getMemberships()[1], mod);
            } catch (NamingException e) {
                LOG.error(e, "Error adding membership to {0}", ids12.getValue());
                assert (false);
            }

            handler.clear();

            newConnector.sync(ObjectClass.GROUP, latestSyncTokenForGroup, handler, oob.build());
            assertEquals(1, handler.getDeleted().size()); // it is not in filter
            assertTrue(handler.getUpdated().isEmpty());

            handler.clear();

            newConnector.sync(ObjectClass.ACCOUNT, latestSyncTokenForUser, handler, oob.build());
            assertTrue(handler.getDeleted().isEmpty());
            assertTrue(handler.getUpdated().isEmpty());
            // ----------------------------------

            // ----------------------------------
            // check sync with updated user (token updated)
            // ----------------------------------
            // user modify sync
            uid11 = CONNECTOR.update(
                    ObjectClass.ACCOUNT, uid11,
                    Set.of(AttributeBuilder.build(
                            "givenName", Set.of("changed"))),
                    null);

            handler.clear();

            CONNECTOR.sync(ObjectClass.ACCOUNT, latestSyncTokenForUser, handler, oob.build());
            latestSyncTokenForUser = handler.getLatestReceivedToken();

            assertTrue(handler.getDeleted().isEmpty());
            assertEquals(1, handler.getUpdated().size());

            handler.clear();

            // check with updated token and without any modification
            CONNECTOR.sync(ObjectClass.ACCOUNT, latestSyncTokenForUser, handler, oob.build());

            assertTrue(handler.getDeleted().isEmpty());
            assertTrue(handler.getUpdated().isEmpty());
            // ----------------------------------
        } finally {
            if (uid12 != null) {
                CONNECTOR.delete(ObjectClass.ACCOUNT, uid12, null);
            }

            if (uid11 != null) {
                // user delete sync
                CONF.setRetrieveDeletedUser(true);

                final ConnectorFacadeFactory factory = ConnectorFacadeFactory.getInstance();
                final APIConfiguration impl = TestHelpers.createTestConfiguration(ADConnector.class, CONF);

                final ConnectorFacade newConnector = factory.newInstance(impl);

                latestSyncTokenForUser = newConnector.getLatestSyncToken(ObjectClass.ACCOUNT);

                newConnector.delete(ObjectClass.ACCOUNT, uid11, null);

                handler.clear();

                newConnector.sync(ObjectClass.ACCOUNT, latestSyncTokenForUser, handler, oob.build());

                assertFalse(handler.getDeleted().isEmpty());
                assertTrue(handler.getDeleted().size() <= 2);
                assertTrue(handler.getDeleted().get(0).getUid().getUidValue().
                        startsWith(UTIL.getEntryIDs("1").getValue()));
                assertNotNull(handler.getDeleted().get(0).getObject().getAttributeByName("sAMAccountName"));
            }
        }
    }

    @Test
    public void verifyObjectGUID() {
        // Ask just for objectGUID
        final OperationOptionsBuilder oob = new OperationOptionsBuilder();
        oob.setAttributesToGet(Set.of("objectGUID"));

        final ConnectorObject object = CONNECTOR.getObject(ObjectClass.ACCOUNT,
                new Uid(UTIL.getEntryIDs("4").getValue()), oob.build());

        assertNotNull(object);

        final Attribute objectGUID = object.getAttributeByName("objectGUID");
        assertNotNull(objectGUID);
        assertNotNull(objectGUID.getValue());
        assertEquals(1, objectGUID.getValue().size());

        assertTrue(objectGUID.getValue().get(0) instanceof String);
        assertFalse(String.class.cast(objectGUID.getValue().get(0)).isEmpty());

        if (LOG.isOk()) {
            LOG.ok("ObjectGUID (String): {0}", objectGUID.getValue().get(0));
        }
    }

    @Test
    public void verifyFilter() {
        // instatiate a new configuration to avoid collisions with sync test
        final ADConfiguration configuration = getSimpleConf(PROP);
        configuration.setSyncStrategy(USNSyncStrategy.class.getName());
        configuration.setBaseContextsToSynchronize("CN=Users," + BASE_CONTEXT);

        final String dn = "CN=" + UTIL.getEntryIDs("5").getKey()
                + ",CN=Users," + configuration.getUserBaseContexts()[0];

        final ADConnection connection = new ADConnection(configuration);
        final LdapContext ctx = connection.getInitialContext();

        assertTrue(DirSyncUtils.verifyCustomFilter(ctx, dn, configuration));

        configuration.setAccountSearchFilter("(&(Objectclass=user)(cn=" + UTIL.getEntryIDs("5").getKey() + "))");
        assertTrue(DirSyncUtils.verifyCustomFilter(ctx, dn, configuration));

        configuration.setAccountSearchFilter("(&(Objectclass=user)(cn=" + UTIL.getEntryIDs("6").getKey() + "))");
        assertFalse(DirSyncUtils.verifyCustomFilter(ctx, dn, configuration));
    }

    @Test
    public void verifySearchWithMemb() {

        final ADConfiguration confWithMembership = getSimpleConf(PROP);
        confWithMembership.setSyncStrategy(USNSyncStrategy.class.getName());
        confWithMembership.setBaseContextsToSynchronize("CN=Users," + BASE_CONTEXT);
        confWithMembership.setMemberships("CN=GroupTestInFilter,CN=Users," + BASE_CONTEXT);

        final ConnectorFacadeFactory factory = ConnectorFacadeFactory.getInstance();
        final APIConfiguration impl = TestHelpers.createTestConfiguration(ADConnector.class, confWithMembership);

        final ConnectorFacade newConnector = factory.newInstance(impl);

        List<Attribute> attrToReplace = Arrays.asList(new Attribute[] {
            AttributeBuilder.build("ldapGroups", "CN=GroupTestInFilter,CN=Users," + BASE_CONTEXT) });

        Uid uid = CONNECTOR.update(
                ObjectClass.ACCOUNT,
                new Uid(UTIL.getEntryIDs("4").getValue()),
                new HashSet<>(attrToReplace),
                null);

        assertNotNull(uid);

        final List<Attribute> results = new ArrayList<>();

        final ResultsHandler handler = co -> results.add(co.getAttributeByName("sAMAccountName"));

        // Ask just for sAMAccountName
        final OperationOptionsBuilder oob = new OperationOptionsBuilder();
        oob.setAttributesToGet(List.of("sAMAccountName"));

        newConnector.search(ObjectClass.ACCOUNT, null, handler, oob.build());

        assertNotNull(results);
        assertEquals(1, results.size());
    }
}
