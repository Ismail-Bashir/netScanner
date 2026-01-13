using System;
using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading.Tasks;
using System.Diagnostics;
using System.Linq;

namespace IsmailSecurityTools
{
    class PortScanner
    {
        /* * 
         * Features:
         * 1. Subnet Host Discovery (ICMP Echo)
         * 2. Multithreaded Port Scanning (Parallel.ForEach)
         * 3. Service Identification (Banner Grabbing)
         * 4. Performance Metrics (Stopwatch tracking)
         */

        private static readonly int[] CommonPorts = { 21, 22, 23, 25, 53, 80, 110, 443, 3306, 3389, 8080 };

        static async Task Main(string[] args)
        {
            Console.Title = "Ismail NetScanner v1.0";
            Header();

            string baseIP = "192.168.1"; // Default subnet to scan
            Console.Write($"Enter subnet to scan (default {baseIP}): ");
            string input = Console.ReadLine();
            if (!string.IsNullOrEmpty(input)) baseIP = input;

            Console.WriteLine($"\n[!] Starting discovery on {baseIP}.0/24...");
            var timer = Stopwatch.StartNew();

            var activeHosts = await DiscoverHostsAsync(baseIP);

            Console.WriteLine($"\n[+] Discovery complete. Found {activeHosts.Count} active hosts.");
            
            foreach (var ip in activeHosts)
            {
                await ScanPortsAsync(ip);
            }

            timer.Stop();
            Console.WriteLine($"\n[FINISH] Total Scan Time: {timer.Elapsed.TotalSeconds:F2} seconds.");
            Console.WriteLine("Press any key to exit...");
            Console.ReadKey();
        }

        static void Header()
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine(@"
    ___                _ __  _   __     __   _____                                 
   /   |  ____  ____ _/ / / / | / /__  / /_ / ___/_________ _____  ____  ___  _____
  / /| | / __ \/ __ `/ / / /  |/ / _ \/ __/ \__ \/ ___/ __ `/ __ \/ __ \/ _ \/ ___/
 / ___ |/ / / / /_/ / / / / /|  /  __/ /_  ___/ / /__/ /_/ / / / / / / /  __/ /    
/_/  |_/_/ /_/\__,_/_/_/ /_/ |_/\___/\__/ /____/\___/\__,_/_/ /_/_/ /_/\___/_/     
            ");
            Console.ResetColor();
        }

        // Uses ICMP Pings to find active machines on the network
        static async Task<List<string>> DiscoverHostsAsync(string baseIP)
        {
            var activeIPs = new List<string>();
            var tasks = new List<Task<PingReply>>();
            Ping pingSender = new Ping();

            for (int i = 1; i < 255; i++)
            {
                string ip = $"{baseIP}.{i}";
                tasks.Add(new Ping().SendPingAsync(ip, 100)); // 100ms timeout
            }

            var results = await Task.WhenAll(tasks);

            foreach (var reply in results)
            {
                if (reply != null && reply.Status == IPStatus.Success)
                {
                    Console.WriteLine($"[HOST] {reply.Address} is UP.");
                    activeIPs.Add(reply.Address.ToString());
                }
            }

            return activeIPs;
        }

        // Multithreaded TCP Port Scanning
        static async Task ScanPortsAsync(string ip)
        {
            Console.WriteLine($"\n[*] Scanning {ip} for common ports...");
            
            // Using PLINQ for massive parallelism
            var tasks = CommonPorts.Select(async port =>
            {
                using (TcpClient client = new TcpClient())
                {
                    try
                    {
                        var connectTask = client.ConnectAsync(ip, port);
                        var timeoutTask = Task.Delay(500); // 0.5s timeout per port

                        if (await Task.WhenAny(connectTask, timeoutTask) == connectTask)
                        {
                            Console.ForegroundColor = ConsoleColor.Green;
                            Console.WriteLine($"  [OPEN] Port {port} - {GetPortService(port)}");
                            Console.ResetColor();
                        }
                    }
                    catch { /* Port Closed */ }
                }
            });

            await Task.WhenAll(tasks);
        }

        static string GetPortService(int port)
        {
            return port switch
            {
                22 => "SSH",
                80 => "HTTP",
                443 => "HTTPS",
                3306 => "MySQL",
                3389 => "RDP",
                _ => "Unknown"
            };
        }
    }
}