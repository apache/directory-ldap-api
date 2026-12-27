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


import java.util.List;

import org.apache.directory.api.i18n.I18n;
import org.apache.directory.api.ldap.model.exception.LdapException;
import org.apache.directory.api.ldap.model.exception.LdapInvalidDnException;
import org.apache.directory.api.ldap.model.message.ResultCodeEnum;
import org.apache.directory.api.ldap.model.schema.AttributeType;
import org.apache.directory.api.ldap.model.schema.SchemaManager;
import org.apache.directory.api.util.Position;
import org.apache.directory.api.util.Strings;


/**
 * A fast LDAP Dn parser that handles only simple DNs. If the Dn contains
 * any special character an {@link LdapInvalidDnException} is thrown.
 *
 * @author <a href="mailto:dev@directory.apache.org">Apache Directory Project</a>
 */
/* No protection*/final class FastDnParser
{
    /**
     * The maximum number of RDNs allowed to be found in a DN.
     * This can be changed by setting the org.apache.directory.api.ldap.model.name.maxRdnsCount
     * system property.
     */
    private static final int MAX_RDNS_COUNT = 1024;
    private static int maxRdnsCount;
    
    /**
     * The maximum DN size.
     * This can be changed by setting the org.apache.directory.api.ldap.model.name.maxDnSize
     * system property.
     */
    private static final int MAX_DN_SIZE = 8192;
    private static int maxDnSize;
    
    
    static 
    {
        maxRdnsCount = Integer.getInteger( "org.apache.directory.api.ldap.model.name.maxRdnsCount", MAX_RDNS_COUNT );
        maxDnSize = Integer.getInteger( "org.apache.directory.api.ldap.model.name.maxDnSize", MAX_DN_SIZE );
    }
    
    /** No constructor allowed */
    private FastDnParser() 
    {
        throw new UnsupportedOperationException( I18n.err(  I18n.ERR_13639_UTILITY_CLASS_CANT_BE_INSTANCIATED ) );
    }

    
    /**
     * Parses a Dn from a String
     *
     * @param name The Dn to parse
     * @return A valid Dn
     * @throws org.apache.directory.api.ldap.model.exception.LdapException If the Dn was invalid
     */
    /* No protection*/static Dn parse( String name ) throws LdapException
    {
        if ( Strings.isEmpty( name ) )
        {
            return Dn.EMPTY_DN;
        }
        
        String trimedName = name.trim();
        
        if ( trimedName.length() == 0 )
        {
            // We have an empty Dn, just get out of the function.
            return Dn.EMPTY_DN;
        }

        if ( trimedName.length() > maxDnSize )
        {
            throw new LdapInvalidDnException( ResultCodeEnum.INVALID_DN_SYNTAX, 
                I18n.err( I18n.ERR_13641_TOO_LONG_RDN, 0 ) );
        }
        
        Dn dn = new Dn();
        parseDn( null, trimedName, dn );
        
        return dn;
    }


    /**
     * Parses a Dn from a String
     *
     * @param schemaManager The SchemaManager
     * @param name The Dn to parse
     * @return A valid Dn
     * @throws LdapException If the Dn was invalid
     */
    /* No protection*/static Dn parse( SchemaManager schemaManager, String name ) throws LdapException
    {
        if ( Strings.isEmpty( name ) )
        {
            return Dn.EMPTY_DN;
        }
        
        if ( name.length() > maxDnSize )
        {
            throw new LdapInvalidDnException( ResultCodeEnum.INVALID_DN_SYNTAX, 
                I18n.err( I18n.ERR_13640_TOO_MANY_RDNS, 0 ) );
        }

        Dn dn = new Dn( schemaManager );
        parseDn( schemaManager, name, dn );
        
        return dn;
    }


    /**
     * Parses the given name string and fills the given Dn object.
     * 
     * @param schemaManager The SchemaManager
     * @param name the name to parse
     * @param dn the Dn to fill
     * 
     * @throws LdapInvalidDnException the invalid name exception
     */
    /* No protection*/static void parseDn( SchemaManager schemaManager, String name, Dn dn ) 
            throws LdapInvalidDnException
    {
        if ( Strings.isEmpty( name ) )
        {
            return;
        }
        
        String trimedName = name.trim();
        
        if ( trimedName.length() == 0 )
        {
            // We have an empty Dn, just get out of the function.
            return;
        }

        if ( trimedName.length() > maxDnSize )
        {
            throw new LdapInvalidDnException( ResultCodeEnum.INVALID_DN_SYNTAX, 
                I18n.err( I18n.ERR_13641_TOO_LONG_RDN, 0 ) );
        }

        String normName = parseDn( schemaManager, trimedName, dn.rdns );
        dn.setUpName( name );
        dn.setNormName( normName );
    }


    /* No protection*/static String parseDn( SchemaManager schemaManager, String name, List<Rdn> rdns ) 
            throws LdapInvalidDnException
    {
        if ( Strings.isEmpty( name ) )
        {
            // We have an empty Dn, just get out of the function.
            return "";
        }
        
        String trimedName = name.trim();
        
        if ( trimedName.length() == 0 )
        {
            // We have an empty Dn, just get out of the function.
            return "";
        }

        // Check the maximum DN length
        if ( trimedName.length() > maxDnSize )
        {
            throw new LdapInvalidDnException( ResultCodeEnum.INVALID_DN_SYNTAX, 
                I18n.err( I18n.ERR_13641_TOO_LONG_RDN, 0 ) );
        }

        Position pos = new Position();

        pos.start = 0;
        pos.length = trimedName.length();
        StringBuilder sb = new StringBuilder();
        int rdnNumber = 0;

        while ( rdnNumber < maxRdnsCount )
        {
            Rdn rdn = new Rdn( schemaManager );
            parseRdnInternal( schemaManager, trimedName, pos, rdn );
            sb.append( rdn.getNormName() );
            rdns.add( rdn );

            if ( !hasMoreChars( pos ) )
            {
                // end of line reached
                break;
            }

            char c = nextChar( trimedName, pos, true );

            switch ( c )
            {
                case ',':
                case ';':
                    // another Rdn to parse
                    sb.append( ',' );
                    break;

                default:
                    throw new LdapInvalidDnException( ResultCodeEnum.INVALID_DN_SYNTAX, 
                            I18n.err( I18n.ERR_13601_EXPECTED_COMMA_SEMI_COLON, c, pos.start ) );
            }
            
            rdnNumber++;
        }
        
        if  ( rdnNumber >= maxRdnsCount )
        {
            throw new LdapInvalidDnException( ResultCodeEnum.INVALID_DN_SYNTAX, 
                I18n.err( I18n.ERR_13640_TOO_MANY_RDNS, pos.start ) );
        }
        
        return sb.toString();
    }


    /**
     * Parses the given name string and fills the given Rdn object.
     * 
     * @param schemaManager The SchemaManager
     * @param name the name to parse
     * @param rdn the Rdn to fill
     * 
     * @throws LdapInvalidDnException the invalid name exception
     */
    /* No protection*/static void parseRdn( SchemaManager schemaManager, String name, Rdn rdn ) 
            throws LdapInvalidDnException
    {
        if ( Strings.isEmpty( name ) )
        {
            throw new LdapInvalidDnException( ResultCodeEnum.INVALID_DN_SYNTAX, I18n.err( I18n.ERR_13602_RDN_EMPTY ) );
        }

        String trimedName = name.trim();
        
        if ( trimedName.length() == 0 )
        {
            // We have an empty Dn, just get out of the function.
            return;
        }

        // Check the maximum DN length
        if ( trimedName.length() > maxDnSize )
        {
            throw new LdapInvalidDnException( ResultCodeEnum.INVALID_DN_SYNTAX, 
                I18n.err( I18n.ERR_13641_TOO_LONG_RDN, 0 ) );
        }

        Position pos = new Position();
        pos.start = 0;
        pos.length = trimedName.length();

        parseRdnInternal( schemaManager, trimedName, pos, rdn );
    }


    private static void parseRdnInternal( SchemaManager schemaManager, String name, Position pos, Rdn rdn ) 
            throws LdapInvalidDnException
    {
        StringBuilder sbNormName = new StringBuilder();
        int rdnStart = pos.start;

        // SPACE*
        matchSpaces( name, pos );

        // attributeType: ALPHA (ALPHA|DIGIT|HYPEN) | NUMERICOID
        String type = matchAttributeType( name, pos );

        // SPACE*
        matchSpaces( name, pos );

        // EQUALS
        matchEquals( name, pos );

        // SPACE*
        matchSpaces( name, pos );

        // here we only match "simple" values
        // stops at \ + # " -> Too Complex Exception
        String upValue = matchValue( name, pos );

        if ( rdn != null )
        {
            String upName = name.substring( rdnStart, pos.start );
            Ava ava = new Ava( schemaManager, type, upValue );
            
            rdn.addAVA( schemaManager, ava );
        
            if ( schemaManager != null )
            {
                AttributeType attributeType = ava.getAttributeType();
                
                if ( attributeType != null )
                {
                    sbNormName.append( ava.getNormType() );
                    sbNormName.append( '=' );
                    sbNormName.append( ava.getValue().getNormalized() );
                }
                else
                {
                    sbNormName.append( type );
                    sbNormName.append( '=' );
                    sbNormName.append( upValue );
                }
            }
            else
            {
                sbNormName.append( Strings.toLowerCaseAscii( type ) );
                sbNormName.append( '=' );
                sbNormName.append( upValue );
            }

            rdn.setUpName( upName );
            rdn.setNormName( sbNormName.toString() );
            rdn.hashCode();
        }
    }


    /**
     * Matches and forgets optional spaces.
     * 
     * @param name the name
     * @param pos the pos
     * @throws LdapInvalidDnException If some invalid chars are found 
     */
    private static void matchSpaces( String name, Position pos ) throws LdapInvalidDnException
    {
        while ( hasMoreChars( pos ) )
        {
            char c = nextChar( name, pos, true );

            if ( c != ' ' )
            {
                pos.start--;
                break;
            }
        }
    }


    /**
     * Matches attribute type.
     * 
     * @param name the name
     * @param pos the pos
     * 
     * @return the matched attribute type
     * 
     * @throws LdapInvalidDnException the invalid name exception
     */
    private static String matchAttributeType( String name, Position pos ) throws LdapInvalidDnException
    {
        char c = nextChar( name, pos, false );

        switch ( c )
        {
            case 'A': case 'B': case 'C': case 'D': case 'E': case 'F': case 'G': case 'H':
            case 'I': case 'J': case 'K': case 'L': case 'M': case 'N': case 'O': case 'P':
            case 'Q': case 'R': case 'S': case 'T': case 'U': case 'V': case 'W': case 'X':
            case 'Y': case 'Z':
            case 'a': case 'b': case 'c': case 'd': case 'e': case 'f': case 'g': case 'h':
            case 'i': case 'j': case 'k': case 'l': case 'm': case 'n': case 'o': case 'p':
            case 'q': case 'r': case 's': case 't': case 'u': case 'v': case 'w':
            case 'x': case 'y': case 'z':
                // descr
                return matchAttributeTypeDescr( name, pos );

            case '0': case '1': case '2': case '3': case '4': case '5': case '6': case '7':
            case '8': case '9':
                // numericoid
                return matchAttributeTypeNumericOid( name, pos );

            default:
                // error
                throw new LdapInvalidDnException( ResultCodeEnum.INVALID_DN_SYNTAX, 
                        I18n.err( I18n.ERR_13604_START_AT_EXPECTED, c, pos.start ) );
        }
    }


    /**
     * Matches attribute type descr.
     * 
     * @param name the name
     * @param pos the pos
     * 
     * @return the attribute type descr
     * 
     * @throws LdapInvalidDnException the invalid name exception
     */
    private static String matchAttributeTypeDescr( String name, Position pos ) throws LdapInvalidDnException
    {
        int start = pos.start;

        while ( hasMoreChars( pos ) )
        {
            char c = nextChar( name, pos, true );

            switch ( c )
            {
                case 'A': case 'B': case 'C': case 'D': case 'E': case 'F': case 'G': case 'H':
                case 'I': case 'J': case 'K': case 'L': case 'M': case 'N': case 'O': case 'P':
                case 'Q': case 'R': case 'S': case 'T': case 'U': case 'V': case 'W': case 'X':
                case 'Y': case 'Z':
                case 'a': case 'b': case 'c': case 'd': case 'e': case 'f': case 'g': case 'h':
                case 'i': case 'j': case 'k': case 'l': case 'm': case 'n': case 'o': case 'p':
                case 'q': case 'r': case 's': case 't': case 'u': case 'v': case 'w':
                case 'x': case 'y': case 'z':
                case '0': case '1': case '2': case '3': case '4': case '5': case '6': case '7':
                case '8': case '9': case '-': 
                case '_': // Violation of the RFC, just because those idiots at Microsoft decided to support it...
                    break;

                case ' ':
                case '=':
                    pos.start--;
                    return name.substring( start, pos.start );

                case '.':
                    // occurs for RDNs of form "oid.1.2.3=test"
                    throw TooComplexDnException.INSTANCE;

                default:
                    // error
                    throw new LdapInvalidDnException( ResultCodeEnum.INVALID_DN_SYNTAX, 
                            I18n.err( I18n.ERR_13605_START_AT_DESCR_EXPECTED, c, pos.start ) );
            }
        }

        return name.substring( start, pos.start );
    }


    /**
     * Matches attribute type numeric OID.
     * 
     * @param name the name
     * @param pos the pos
     * 
     * @return the attribute type OID
     * 
     * @throws org.apache.directory.api.ldap.model.exception.LdapInvalidDnException the invalid name exception
     */
    private static String matchAttributeTypeNumericOid( String name, Position pos ) throws LdapInvalidDnException
    {
        int dotCount = 0;
        int start = pos.start;

        while ( true )
        {
            char c = nextChar( name, pos, true );

            switch ( c )
            {
                case '0':
                    // leading '0', no other digit may follow!
                    c = nextChar( name, pos, true );

                    switch ( c )
                    {
                        case '.':
                            dotCount++;
                            break;

                        case ' ':
                        case '=':
                            pos.start--;
                            break;

                        default:
                            throw new LdapInvalidDnException( ResultCodeEnum.INVALID_DN_SYNTAX, I18n.err(
                                I18n.ERR_13606_EXPECTED_NUMERICOID, c, pos.start ) );
                    }

                    break;

                case '1': case '2': case '3': case '4': case '5': case '6': case '7': case '8': case '9':
                    boolean inInnerLoop = true;

                    while ( inInnerLoop )
                    {
                        c = nextChar( name, pos, true );

                        switch ( c )
                        {
                            case ' ':
                            case '=':
                                inInnerLoop = false;
                                pos.start--;
                                break;

                            case '.':
                                inInnerLoop = false;
                                dotCount++;
                                break;
                                
                            case '0': case '1': case '2': case '3': case '4': 
                            case '5': case '6': case '7': case '8': case '9':
                                break;

                            default:
                                throw new LdapInvalidDnException( ResultCodeEnum.INVALID_DN_SYNTAX, I18n.err(
                                    I18n.ERR_13606_EXPECTED_NUMERICOID, c, pos.start ) );
                        }
                    }

                    break;

                case ' ':
                case '=':
                    pos.start--;

                    if ( dotCount > 0 )
                    {
                        return name.substring( start, pos.start );
                    }
                    else
                    {
                        throw new LdapInvalidDnException( ResultCodeEnum.INVALID_DN_SYNTAX, 
                                I18n.err( I18n.ERR_13607_DOT_MISSING_IN_OID ) );
                    }

                default:
                    throw new LdapInvalidDnException( ResultCodeEnum.INVALID_DN_SYNTAX, 
                            I18n.err( I18n.ERR_13608_START_AT_NUMERICOID_EXPECTED, c, pos.start ) );
            }
        }
    }


    /**
     * Matches the equals character.
     * 
     * @param name the name
     * @param pos the pos
     * 
     * @throws LdapInvalidDnException the invalid name exception
     */
    private static void matchEquals( String name, Position pos ) throws LdapInvalidDnException
    {
        char c = nextChar( name, pos, true );

        if ( c != '=' )
        {
            throw new LdapInvalidDnException( ResultCodeEnum.INVALID_DN_SYNTAX, 
                    I18n.err( I18n.ERR_13609_EQUAL_EXPECTED, c, pos.start ) );
        }
    }


    /**
     * Matches the assertion value. This method only handles simple values.
     * If we find any special character (BACKSLASH, PLUS, SHARP or DQUOTE),
     * a LdapInvalidDnException will be thrown.
     * 
     * @param name the name
     * @param pos the pos
     * 
     * @return the string
     * 
     * @throws LdapInvalidDnException the invalid name exception
     */
    private static String matchValue( String name, Position pos ) throws LdapInvalidDnException
    {
        int start = pos.start;
        int numTrailingSpaces = 0;

        while ( true )
        {
            if ( !hasMoreChars( pos ) )
            {
                return name.substring( start, pos.start - numTrailingSpaces );
            }

            char c = nextChar( name, pos, true );

            switch ( c )
            {
                case '\\':
                case '+':
                case '#':
                case '"':
                    throw TooComplexDnException.INSTANCE;

                case ',':
                case ';':
                    pos.start--;
                    return name.substring( start, pos.start - numTrailingSpaces );

                case ' ':
                    numTrailingSpaces++;
                    break;

                default:
                    numTrailingSpaces = 0;
            }
        }
    }


    /**
     * Gets the next character.
     * 
     * @param name the name
     * @param pos the pos
     * @param increment true to increment the position
     * 
     * @return the character
     * @throws LdapInvalidDnException If no more characters are available
     */
    private static char nextChar( String name, Position pos, boolean increment ) throws LdapInvalidDnException
    {
        if ( !hasMoreChars( pos ) )
        {
            throw new LdapInvalidDnException( ResultCodeEnum.INVALID_DN_SYNTAX, 
                    I18n.err( I18n.ERR_13610_NO_MORE_CHAR_AVAILABLE, pos.start ) );
        }

        char c = name.charAt( pos.start );

        if ( increment )
        {
            pos.start++;
        }

        return c;
    }


    /**
     * Checks if there are more characters.
     * 
     * @param pos the pos
     * 
     * @return true, if more characters are available
     */
    private static boolean hasMoreChars( Position pos )
    {
        return pos.start < pos.length;
    }
}
