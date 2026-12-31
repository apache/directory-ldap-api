/*
 *  Licensed to the Apache Software Foundation (ASF) under one
 *  or more contributor license agreements.  See the NOTICE file
 *  distributed with this work for additional information
 *  regarding copyright ownership.  The ASF licenses this file
 *  to you under the Apache License, Version 2.0 (the
 *  "License"); you may not use this file except in compliance
 *  with the License.  You may obtain a copy of the License at
 * 
 *    https://www.apache.org/licenses/LICENSE-2.0
 * 
 *  Unless required by applicable law or agreed to in writing,
 *  software distributed under the License is distributed on an
 *  "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 *  KIND, either express or implied.  See the License for the
 *  specific language governing permissions and limitations
 *  under the License.
 * 
 */
package org.apache.directory.api.ldap.model.name;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.apache.directory.api.ldap.model.exception.LdapException;
import org.apache.directory.api.ldap.model.exception.LdapInvalidDnException;
import org.apache.directory.api.ldap.model.schema.SchemaManager;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;

/**
 * Test the class Dn, and check that we can't have a DN with a length exceeding the imit
 *
 * @author <a href="mailto:dev@directory.apache.org">Apache Directory Project</a>
 */
@Execution(ExecutionMode.CONCURRENT)
public class DnTest
{
    /** A null schemaManager used in tests */
    SchemaManager schemaManager = null;


    @Test
    public void testAddRdn() throws LdapInvalidDnException
    {
        Dn dn = new Dn( "B=b,A=a" );
        Rdn rdn = new Rdn( "C=c" );
        
        dn = dn.add( rdn );
        
        assertEquals( "C=c,B=b,A=a", dn.getName() );
        assertEquals( "c=c,b=b,a=a", dn.getNormName() );
    }
    
    @Test
    public void ancestorCheck() throws LdapInvalidDnException
    {
        Dn group = new Dn( "ou=group,ou=base" );
        Dn base = new Dn( "ou=base" );

        Dn ancestor = group.getAncestorOf( "ou=group" );
        assertEquals( ancestor, base );
    }


    private static String manyRdns( String rdn, int count )
    {
        StringBuilder sb = new StringBuilder( rdn );

        for ( int i = 1; i < count; i++ )
        {
            sb.append( ',' ).append( rdn );
        }

        return sb.toString();
    }


    /** The time to parse a Dn must not grow with the square of its length */
    @Test
    public void testManySimpleRdns()
    {
        String name = manyRdns( "a=b", 250_000 );

        assertThrows( LdapInvalidDnException.class, () ->
        {
            new Dn( name ).size();
        });
    }


    /** The time to parse a Dn must not grow with the square of its length 
     * @throws LdapException */
    @Test
    @Disabled
    public void testManySimpleRdnsTime() throws LdapException
    {
        String name = manyRdns( "a=b", 250_000 );

        long t0 = System.currentTimeMillis();
        assertEquals( 250_000, new Dn( name ).size() );
        long t1 = System.currentTimeMillis();
        System.out.println( "Delta 250 000 simple RDNs : " + ( t1 - t0 ));
    }


    /** The same with escaped characters, which another parser handles */
    @Test
    public void testManyEscapedRdns()
    {
        String name = manyRdns( "a=\\,b", 125_000 );

        assertThrows( LdapInvalidDnException.class, () ->
        {
            new Dn( name ).size();
        });
    }


    /** The same with escaped characters, which another parser handles */
    @Disabled
    @Test
    public void testManyEscapedRdnsTime() throws LdapException
    {
        String name = manyRdns( "a=\\,b", 170_000 );

        long t0 = System.currentTimeMillis();
        assertEquals( 170_000, new Dn( name ).size() );
        long t1 = System.currentTimeMillis();
        System.out.println( "Delta 170 000 escaped RDNs : " + ( t1 - t0 ));
    }


    /** The same with hexadecimal values */
    @Test
    public void testManyHexRdns()
    {
        String name = "a=\\,b," + manyRdns( "a=#6162", 125_000 );

        assertThrows( LdapInvalidDnException.class, () ->
        {
            new Dn( name ).size();
        });
    }


    /** The same with hexadecimal values */
    @Test
    @Disabled
    public void testManyHexRdnsTime() throws LdapException
    {
        String name = "a=\\,b," + manyRdns( "a=#6162", 125_000 );

        long t0 = System.currentTimeMillis();
        assertEquals( 125_001, new Dn( name ).size() );
        long t1 = System.currentTimeMillis();
        System.out.println( "Delta 125 000 hex RDNs : " + ( t1 - t0 ));
    }


    @Test
    public void testEscapedValuesAreKept() throws LdapInvalidDnException
    {
        Dn dn = new Dn( "a=x\\,y\\+z\\\\,b=\\C3\\A9\\;,c=#6162,d=e  " );

        assertEquals( 4, dn.size() );
        assertEquals( "x,y+z\\", dn.getRdn( 0 ).getValue() );
        assertEquals( "\u00E9;", dn.getRdn( 1 ).getValue() );
        assertEquals( "ab", dn.getRdn( 2 ).getValue() );
        assertEquals( "e", dn.getRdn( 3 ).getValue() );
    }
}
