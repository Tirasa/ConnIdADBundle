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
package net.tirasa.connid.bundles.ad.util;

import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.naming.ldap.Control;
import javax.naming.ldap.LdapContext;
import net.tirasa.adsddl.ntsd.controls.DirSyncControl;
import net.tirasa.connid.bundles.ad.ADConfiguration;
import net.tirasa.connid.bundles.ad.ADConnector;
import net.tirasa.connid.bundles.ldap.search.LdapInternalSearch;
import org.identityconnectors.common.StringUtil;
import org.identityconnectors.common.logging.Log;
import org.identityconnectors.framework.spi.AbstractConfiguration;

public final class DirSyncUtils {

    private static final Log LOG = Log.getLog(DirSyncUtils.class);

    private DirSyncUtils() {
    }

    public static String createDirSyncUFilter(final ADConfiguration conf, final ADUtilities utils) {

        final String isDeleted = String.valueOf(conf.isRetrieveDeletedUser()).toUpperCase();

        final StringBuilder filter = new StringBuilder();
        final StringBuilder mfilter = new StringBuilder();
        final StringBuilder ufilter = new StringBuilder();

        mfilter.append("(objectClass=group)");

        ufilter.append(ADUtilities.getMembershipSearchFilter(conf));

        ufilter.insert(0, "(&(objectClass=user)").append(")");

        filter.append("(|").append(ufilter).append(mfilter).
                append("(&(isDeleted=").append(isDeleted).append(")(objectClass=user)))");

        return filter.toString();
    }

    public static String createDirSyncGFilter(final ADConfiguration conf) {
        final StringBuilder filter = new StringBuilder();

        if (conf.isRetrieveDeletedGroup()) {
            filter.append("(objectClass=group)");
        } else {
            filter.append("(&(objectClass=group)(! (isDeleted=TRUE)))");
        }

        return filter.toString();
    }

    public static String createDirSyncAOFilter(final ADConfiguration conf) {
        return createDirSyncAOFilter(conf, conf.isRetrieveDeletedAnyObject());
    }

    public static String createDirSyncAOFilter(final ADConfiguration conf, boolean isDeleted) {
        final StringBuilder filter = new StringBuilder();
        final StringBuilder oclassFilter = new StringBuilder();
        String[] anyObjectClasses = conf.getAnyObjectClasses();
        if (anyObjectClasses.length > 1) {
            if (conf.isFilterWithOrInsteadOfAnd()) {
                oclassFilter.append("(|");
            } else {
                oclassFilter.append("(&");
            }
        }
        for (String oclass : anyObjectClasses) {
            oclassFilter.append("(objectClass=");
            oclassFilter.append(oclass);
            oclassFilter.append(")");
        }
        if (anyObjectClasses.length > 1) {
            oclassFilter.append(")");
        }

        if (isDeleted) {
            filter.append(oclassFilter.toString());
        } else {
            filter.append("(&");
            filter.append(oclassFilter.toString());
            filter.append("(!(isDeleted=TRUE)))");
        }

        return filter.toString();
    }

    public static String createLdapUFilter(final ADConfiguration conf) {

        final String[] memberships = conf.getMemberships();

        final String isDeleted = String.valueOf(conf.isRetrieveDeletedUser()).toUpperCase();

        final StringBuilder filter = new StringBuilder();
        final StringBuilder mfilter = new StringBuilder();
        final StringBuilder ufilter = new StringBuilder();

        if (memberships != null && memberships.length > 0) {
            mfilter.append("(&(objectClass=group)(|");
            ufilter.append(conf.isMembershipsInOr() ? "(|" : "(&");

            for (String group : memberships) {
                mfilter.append("(distinguishedName=").append(group).append(")");
                ufilter.append("(").append(ADConnector.MEMBEROF).append("=").append(group).append(")");
            }

            ufilter.append(")");
            mfilter.append("))");
        }

        ufilter.insert(0, "(&(objectClass=user)").append(")");

        filter.append("(|").append(ufilter).append(mfilter).
                append("(&(isDeleted=").append(isDeleted).append(")(objectClass=user)))");

        return filter.toString();
    }

    /**
     * Verify custom filter (used to validate any retrieved user).
     *
     * @param ctx ldap context.
     * @param dn user distinguished name.
     * @param conf connector configuration.
     * @return TRUE if verified; FALSE otherwise.
     */
    public static boolean verifyCustomFilter(
            final LdapContext ctx,
            final String dn,
            final ADConfiguration conf) {
        return verifyFilter(ctx, dn, getFilter(conf));
    }

    /**
     * Verify complete filter including the custom one. This method is used to validate users 'IN' group.
     *
     * @param conf connector configuration.
     * @return TRUE if verified; FALSE otherwise.
     */
    public static String getUserFilter(final ADConfiguration conf) {

        final StringBuilder filter = new StringBuilder();
        filter.append("(&(").append(createLdapUFilter(conf)).append(")");

        filter.append(getFilter(conf) != null ? getFilter(conf) : "").append(")");

        return filter.toString();
    }

    public static boolean verifyFilter(
            final LdapContext ctx,
            final String dn,
            final String filter) {

        final SearchControls searchCtls = LdapInternalSearch.createDefaultSearchControls();

        searchCtls.setSearchScope(SearchControls.OBJECT_SCOPE);
        searchCtls.setReturningAttributes(new String[] {});

        boolean found = true;

        if (StringUtil.isNotBlank(filter)) {
            try {
                final NamingEnumeration<SearchResult> res = ctx.search(dn, filter, searchCtls);
                found = res != null && res.hasMoreElements();
            } catch (NamingException ex) {
                LOG.warn(ex, "Error searching for {0}", filter);
                found = false;
            }
        }

        return found;
    }

    private static String getFilter(final AbstractConfiguration conf) {
        return ((ADConfiguration) conf).getAccountSearchFilter();
    }

    /**
     * Extract the cookie from the DirSync response control, without relying on internal JDK classes.
     *
     * @param control LDAP response control.
     * @return the DirSync cookie, or {@code null} if the supplied control is not a DirSync response control
     *         with cookie.
     */
    public static byte[] getDirSyncCookie(final Control control) {
        if (control == null || !DirSyncControl.OID.equals(control.getID())) {
            return null;
        }

        final byte[] encodedValue = control.getEncodedValue();
        if (encodedValue == null || encodedValue.length == 0) {
            return null;
        }

        try {
            final int[] offset = { 0 };

            // SEQUENCE { INTEGER flags, INTEGER maxReturnLength, OCTET STRING cookie }
            if ((encodedValue[offset[0]++] & 0xFF) != 0x30) {
                return null;
            }
            readLength(encodedValue, offset);

            for (int i = 0; i < 2; i++) {
                if ((encodedValue[offset[0]++] & 0xFF) != 0x02) {
                    return null;
                }
                final int valueLength = readLength(encodedValue, offset);
                offset[0] += valueLength;
            }

            if ((encodedValue[offset[0]++] & 0xFF) != 0x04) {
                return null;
            }
            final int cookieLength = readLength(encodedValue, offset);
            if (cookieLength == 0) {
                return null;
            }

            final byte[] cookie = new byte[cookieLength];
            System.arraycopy(encodedValue, offset[0], cookie, 0, cookieLength);
            return cookie;
        } catch (ArrayIndexOutOfBoundsException e) {
            LOG.warn(e, "Malformed DirSync response control");
            return null;
        }
    }

    private static int readLength(final byte[] data, final int[] offset) {
        int length = data[offset[0]++] & 0xFF;
        if ((length & 0x80) != 0) {
            final int numBytes = length & 0x7F;
            length = 0;
            for (int i = 0; i < numBytes; i++) {
                length = (length << 8) | (data[offset[0]++] & 0xFF);
            }
        }
        return length;
    }
}
