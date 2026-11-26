import type { FunctionalLab } from './types';
import { NET001 } from './functional/net001';
import { NET002 } from './functional/net002';
import { NET003 } from './functional/net003';
import { NET004 } from './functional/net004';
import { NET005 } from './functional/net005';
import { NET006, NET007, NET008, NET009, NET010 } from './functional/routing';
import { NET011, NET012, NET013, NET014 } from './functional/vlans';
import { NET015, NET016, NET017, NET018 } from './functional/services';
import { NET019, NET020 } from './functional/analysis';
import { ADV001, ADV002, ADV003, ADV009, ADV011 } from './functional/advRouting';
import { ADV006, ADV007, ADV008, ADV010 } from './functional/advSwitching';
import { ADV012, ADV013 } from './functional/advWan';
import { ADV004, ADV005 } from './functional/ipv6';
import { ADV014, ADV015 } from './functional/enterprise';
import { LNX001, LNX002, LNX003, LNX004, LNX005, LNX006, LNX007, LNX008 } from './functional/linux1';
import { WIN001, WIN002, WIN003, WIN004, WIN005, WIN006, WIN007, WIN008 } from './functional/windows1';
import { WIN009, WIN010, WIN011, WIN012, WIN013, WIN014, WIN015 } from './functional/windows2';
import { SEC001, SEC002, SEC003, SEC004, SEC005, SEC006, SEC007, SEC008, SEC009, SEC010 } from './functional/sec1';
import { SEC011, SEC012, SEC013, SEC014, SEC015, SEC016, SEC017, SEC018, SEC019, SEC020 } from './functional/sec2';
import { ETH001, ETH002, ETH003, ETH004, ETH005, ETH006, ETH007, ETH008 } from './functional/eth1';
import { ETH009, ETH010, ETH011, ETH012, ETH013, ETH014, ETH015 } from './functional/eth2';
import { ICS001, ICS002, ICS003, ICS004, ICS005, ICS006 } from './functional/ics1';
import { ICS007, ICS008, ICS009, ICS010, ICS011 } from './functional/ics2';
import { ICS012, ICS013, ICS014, ICS015 } from './functional/ics3';
import { CAP001, CAP002 } from './functional/cap';
import { NET021 } from './functional/l2attacks';
import { SEC021 } from './functional/sec3';
import { ICS016 } from './functional/ics4';
import { ADV016, ADV017, ADV018 } from './functional/ipv6b';
import { NET022, NET023 } from './functional/l2attacks2';
import { ICS017, ICS018, ICS019, ICS020 } from './functional/ics5';
import { SOC001, SOC002, SOC003, SOC004, SOC005, SOC006, SOC007, SOC008, SOC009, SOC010 } from './functional/soc1';
import { SOC011, SOC012, SOC013, SOC014, SOC015, SOC016, SOC017, SOC018, SOC019, SOC020 } from './functional/soc2';
import { LNX009, LNX010, LNX011, LNX012, LNX013, LNX014, LNX015 } from './functional/linux2';
import { NET024 } from './functional/netWireless';
import { NET025 } from './functional/netCloud';
import { NET026 } from './functional/netPhysical';

export * from './catalog';
export * from './types';

/** Registry of implemented labs. To add a lab: implement FunctionalLab, register it here and in FUNCTIONAL_IDS. */
export const FUNCTIONAL: Record<string, FunctionalLab> = {
  'NET-001': NET001,
  'NET-002': NET002,
  'NET-003': NET003,
  'NET-004': NET004,
  'NET-005': NET005,
  'NET-006': NET006,
  'NET-007': NET007,
  'NET-008': NET008,
  'NET-009': NET009,
  'NET-010': NET010,
  'NET-011': NET011,
  'NET-012': NET012,
  'NET-013': NET013,
  'NET-014': NET014,
  'NET-015': NET015,
  'NET-016': NET016,
  'NET-017': NET017,
  'NET-018': NET018,
  'NET-019': NET019,
  'NET-020': NET020,
  'NET-021': NET021,
  'NET-022': NET022,
  'NET-023': NET023,
  'NET-024': NET024,
  'NET-025': NET025,
  'NET-026': NET026,
  'ADV-001': ADV001,
  'ADV-002': ADV002,
  'ADV-004': ADV004,
  'ADV-005': ADV005,
  'ADV-012': ADV012,
  'ADV-013': ADV013,
  'ADV-014': ADV014,
  'ADV-015': ADV015,
  'ADV-016': ADV016,
  'ADV-017': ADV017,
  'ADV-018': ADV018,
  'LNX-001': LNX001,
  'LNX-002': LNX002,
  'LNX-003': LNX003,
  'LNX-004': LNX004,
  'LNX-005': LNX005,
  'LNX-006': LNX006,
  'LNX-007': LNX007,
  'LNX-008': LNX008,
  'LNX-009': LNX009,
  'LNX-010': LNX010,
  'LNX-011': LNX011,
  'LNX-012': LNX012,
  'LNX-013': LNX013,
  'LNX-014': LNX014,
  'LNX-015': LNX015,
  'WIN-001': WIN001,
  'WIN-002': WIN002,
  'WIN-003': WIN003,
  'WIN-004': WIN004,
  'WIN-005': WIN005,
  'WIN-006': WIN006,
  'WIN-007': WIN007,
  'WIN-008': WIN008,
  'WIN-009': WIN009,
  'WIN-010': WIN010,
  'WIN-011': WIN011,
  'WIN-012': WIN012,
  'WIN-013': WIN013,
  'WIN-014': WIN014,
  'WIN-015': WIN015,
  'SEC-001': SEC001,
  'SEC-002': SEC002,
  'SEC-003': SEC003,
  'SEC-004': SEC004,
  'SEC-005': SEC005,
  'SEC-006': SEC006,
  'SEC-007': SEC007,
  'SEC-008': SEC008,
  'SEC-009': SEC009,
  'SEC-010': SEC010,
  'SEC-011': SEC011,
  'SEC-012': SEC012,
  'SEC-013': SEC013,
  'SEC-014': SEC014,
  'SEC-015': SEC015,
  'SEC-016': SEC016,
  'SEC-017': SEC017,
  'SEC-018': SEC018,
  'SEC-019': SEC019,
  'SEC-020': SEC020,
  'SEC-021': SEC021,
  'ETH-001': ETH001,
  'ETH-002': ETH002,
  'ETH-003': ETH003,
  'ETH-004': ETH004,
  'ETH-005': ETH005,
  'ETH-006': ETH006,
  'ETH-007': ETH007,
  'ETH-008': ETH008,
  'ETH-009': ETH009,
  'ETH-010': ETH010,
  'ETH-011': ETH011,
  'ETH-012': ETH012,
  'ETH-013': ETH013,
  'ETH-014': ETH014,
  'ETH-015': ETH015,
  'ICS-001': ICS001,
  'ICS-002': ICS002,
  'ICS-003': ICS003,
  'ICS-004': ICS004,
  'ICS-005': ICS005,
  'ICS-006': ICS006,
  'ICS-007': ICS007,
  'ICS-008': ICS008,
  'ICS-009': ICS009,
  'ICS-010': ICS010,
  'ICS-011': ICS011,
  'ICS-012': ICS012,
  'ICS-013': ICS013,
  'ICS-014': ICS014,
  'ICS-015': ICS015,
  'ICS-016': ICS016,
  'ICS-017': ICS017,
  'ICS-018': ICS018,
  'ICS-019': ICS019,
  'ICS-020': ICS020,
  'CAP-001': CAP001,
  'CAP-002': CAP002,
  'SOC-001': SOC001,
  'SOC-002': SOC002,
  'SOC-003': SOC003,
  'SOC-004': SOC004,
  'SOC-005': SOC005,
  'SOC-006': SOC006,
  'SOC-007': SOC007,
  'SOC-008': SOC008,
  'SOC-009': SOC009,
  'SOC-010': SOC010,
  'SOC-011': SOC011,
  'SOC-012': SOC012,
  'SOC-013': SOC013,
  'SOC-014': SOC014,
  'SOC-015': SOC015,
  'SOC-016': SOC016,
  'SOC-017': SOC017,
  'SOC-018': SOC018,
  'SOC-019': SOC019,
  'SOC-020': SOC020,
  'ADV-003': ADV003,
  'ADV-006': ADV006,
  'ADV-007': ADV007,
  'ADV-008': ADV008,
  'ADV-009': ADV009,
  'ADV-010': ADV010,
  'ADV-011': ADV011,
};
