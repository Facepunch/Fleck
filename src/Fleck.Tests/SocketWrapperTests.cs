using System;
using System.Threading.Tasks;
using NUnit.Framework;
using System.Net.Sockets;
using System.Net;
using System.Runtime.CompilerServices;
using System.Threading;


namespace Fleck.Tests
{
    [TestFixture]
    public class SocketWrapperDisposeTest
    {
        private Socket _client;
        private EndPoint _endpoint;
        private SocketWrapper _wrapper;

        [SetUp]
        public void Setup()
        {
            _endpoint = new IPEndPoint(IPAddress.Loopback, 45982);
            _client = new Socket(_endpoint.AddressFamily, SocketType.Stream, ProtocolType.IP);

            _wrapper = new SocketWrapper(_client);
            _wrapper.Bind(_endpoint);
            _wrapper.Listen(100);
        }

        [Test]
        public void ShouldCompleteAcceptTaskOnDispose()
        {
            Task task = _wrapper.Accept(socket => { }, exception => { });
            _wrapper.Dispose();

            Assert.DoesNotThrow(task.Wait);
            Assert.IsTrue(task.IsCompleted);
        }
    }

    [TestFixture]
    public class SocketWrapperResetTest
    {
        [Test]
        public void ShouldKeepRemoteEndPointAfterPeerReset()
        {
            using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.IP);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(10);

            using var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.IP);
            client.Connect(listener.LocalEndPoint);
            var clientEndPoint = (IPEndPoint)client.LocalEndPoint;

            using var accepted = listener.Accept();
            var wrapper = new SocketWrapper(accepted);

            client.LingerState = new LingerOption(true, 0);
            client.Close();
            Thread.Sleep(100);

            Assert.AreEqual(clientEndPoint.Address, wrapper.RemoteIpAddress);
            Assert.AreEqual(clientEndPoint.Port, wrapper.RemotePort);
        }
    }

    [TestFixture]
    public class SocketWrapperCloseTest
    {
        [Test]
        public void ShouldObserveReadAbortedByClose()
        {
            var unobserved = 0;
            EventHandler<UnobservedTaskExceptionEventArgs> handler = (sender, e) =>
            {
                Interlocked.Increment(ref unobserved);
                e.SetObserved();
            };

            TaskScheduler.UnobservedTaskException += handler;
            try
            {
                ReadThenClose();

                GC.Collect();
                GC.WaitForPendingFinalizers();

                Assert.AreEqual(0, unobserved);
            }
            finally
            {
                TaskScheduler.UnobservedTaskException -= handler;
            }
        }

        // a separate method so nothing keeps the aborted read's task alive once it returns
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static void ReadThenClose()
        {
            using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.IP);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(10);

            using var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.IP);
            client.Connect(listener.LocalEndPoint);

            var wrapper = new SocketWrapper(listener.Accept());
            using var ended = new ManualResetEventSlim();

            wrapper.Stream.BeginRead(new byte[16], 0, 16, result =>
            {
                try
                {
                    wrapper.Stream.EndRead(result);
                }
                catch (Exception)
                {
                    // the read was aborted by the close
                }

                ended.Set();
            }, null);

            wrapper.Close();

            Assert.IsTrue(ended.Wait(5000));
        }
    }

    [TestFixture]
    public class SocketWrapperTests
    {
        private Socket _socket;
        private Socket _listener;
        private Socket _client;
        private EndPoint _endpoint;
        private SocketWrapper _wrapper;

        [SetUp]
        public void Setup()
        {
            _listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.IP);
            _endpoint = new IPEndPoint(IPAddress.Loopback, 45982);
            _listener.Bind(_endpoint);
            _listener.Listen(10);

            _client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.IP);
            ThreadPool.QueueUserWorkItem(x => {
                Thread.Sleep(100);
                _client.Connect(_endpoint);
            });
            _socket = _listener.Accept();

            _wrapper = new SocketWrapper(_socket);
        }

        [TearDown]
        public void TearDown()
        {
            _socket.Dispose();
            _client.Dispose();
            _listener.Dispose();
            _wrapper.Dispose();
        }
    }
}

